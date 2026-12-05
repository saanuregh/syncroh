// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Admitting a signed batch: signature, membership, authorization, counters, sequence
//! continuity per author and epoch, and the checks for a cloned identity (decision 30).

use std::time::Duration;

use super::{
    COUNTER_AHEAD_LIMIT_SECS, Command, ISSUED_LIMIT, PauseReason, Planner, RejectReason,
    StatusEvent,
};
use crate::crypto::sha384;
use crate::index::{FileRecord, SignedBatch};

/// How many record digests per author and epoch are kept to compare relayed batches.
const RECEIVED_WINDOW: usize = 1024;

fn digest(record: &FileRecord) -> [u8; 48] {
    let bytes = postcard::to_allocvec(record).unwrap_or_default();
    sha384(&[&bytes])
}

fn reject(batch: &SignedBatch, reason: RejectReason, out: &mut Vec<Command>) {
    out.push(Command::Report(StatusEvent::BatchRejected {
        author: batch.author,
        reason,
    }));
}

impl Planner {
    /// Order: signature, folder, this device's own identity, a refused cloned author, author
    /// membership, per-record authorization, counter bound, sequence continuity, a second
    /// version of records already received; then merge, ignore routing, name check, directory
    /// check and the guard. A batch is accepted or rejected whole, since it is signed as a unit
    /// and a partly applied batch would leave a hole in the author's sequence. Batches of an
    /// author's older epochs are merged like current ones: records carry their own versions,
    /// so an old record never undoes a newer one.
    pub(super) fn on_batch(&mut self, now: Duration, batch: SignedBatch, out: &mut Vec<Command>) {
        let checked = batch
            .verify(&self.config.cluster_root)
            .map_err(|error| RejectReason::BadSignature(error.to_string()))
            .and_then(|()| {
                if batch.folder == self.config.folder {
                    Ok(())
                } else {
                    Err(RejectReason::WrongFolder)
                }
            });
        if let Err(reason) = checked {
            reject(&batch, reason, out);
            return;
        }
        if batch.author == self.me && batch.epoch > self.config.epoch && self.resyncing() {
            self.adopt_epoch_above(batch.epoch, out);
        }
        if batch.author == self.me && batch.epoch >= self.config.epoch {
            self.check_own_batch(&batch, out);
            return;
        }
        let admitted = self
            .admit(now, &batch)
            .and_then(|()| self.continuity(&batch))
            .and_then(|skip| self.same_as_received(&batch, skip).map(|()| skip));
        let skip = match admitted {
            Ok(skip) => skip,
            Err(reason) => {
                match reason {
                    RejectReason::SequenceGap { .. } => {
                        out.push(Command::RequestBatches(self.batch_request()));
                    }
                    // Step past a contiguous refused batch, so the author's later batches are
                    // still judged on their own instead of all failing as gaps.
                    RejectReason::Unauthorized { .. } | RejectReason::CounterTooFarAhead { .. }
                        if self.continuity(&batch).is_ok() =>
                    {
                        self.advance(&batch);
                    }
                    RejectReason::ClonedIdentity { .. } => {
                        self.cloned_authors.insert(batch.author);
                    }
                    _ => {}
                }
                reject(&batch, reason, out);
                return;
            }
        };
        self.advance(&batch);
        self.remember_received(&batch);
        let records = batch.records.into_iter().skip(skip).collect();
        self.merge_remote(now, records, true, out);
    }

    /// Signature and folder are already checked.
    fn admit(&self, now: Duration, batch: &SignedBatch) -> Result<(), RejectReason> {
        if self.cloned_authors.contains(&batch.author) {
            return Err(RejectReason::ClonedIdentity {
                epoch: batch.epoch,
                sequence: batch.first_seq,
            });
        }
        if !self.devices.contains(&batch.author) {
            return Err(RejectReason::UnknownAuthor);
        }
        if self.authorizer.is_none() {
            return Err(RejectReason::NoPolicy);
        }
        for record in &batch.records {
            if !self.allowed(&batch.author, &record.path, record.deleted) {
                return Err(RejectReason::Unauthorized {
                    path: record.path.clone(),
                    deleted: record.deleted,
                });
            }
        }
        let limit = now.as_secs().saturating_add(COUNTER_AHEAD_LIMIT_SECS);
        for record in &batch.records {
            let vectors = [
                &record.version,
                &record.content_version,
                &record.mode_version,
            ];
            if vectors
                .iter()
                .any(|vector| vector.iter().any(|(_, counter)| counter > limit))
            {
                return Err(RejectReason::CounterTooFarAhead {
                    path: record.path.clone(),
                });
            }
        }
        Ok(())
    }

    /// The number of leading records already received in the batch's epoch.
    fn continuity(&self, batch: &SignedBatch) -> Result<usize, RejectReason> {
        let expected = self
            .progress
            .get(&batch.author)
            .and_then(|epochs| epochs.get(&batch.epoch))
            .copied()
            .unwrap_or(1);
        if batch.first_seq > expected {
            return Err(RejectReason::SequenceGap {
                expected,
                actual: batch.first_seq,
            });
        }
        let seen = usize::try_from(expected - batch.first_seq).unwrap_or(usize::MAX);
        Ok(seen.min(batch.records.len()))
    }

    /// Never moves an author's progress in an epoch backwards.
    fn advance(&mut self, batch: &SignedBatch) {
        let count = u64::try_from(batch.records.len()).unwrap_or(u64::MAX);
        let end = batch.first_seq.saturating_add(count);
        let next = self
            .progress
            .entry(batch.author)
            .or_default()
            .entry(batch.epoch)
            .or_insert(1);
        *next = (*next).max(end);
    }

    /// Records already received (the first `skip` of the batch) must match what arrived
    /// before: two valid batches with one author, epoch and sequence but other records mean
    /// two devices hold that author's key (decision 30). The author is refused until the spec
    /// changes; this folder keeps running, so a clone cannot stop other devices' folders.
    fn same_as_received(&self, batch: &SignedBatch, skip: usize) -> Result<(), RejectReason> {
        let Some(seen) = self.received.get(&(batch.author, batch.epoch)) else {
            return Ok(());
        };
        let second = batch.records[..skip].iter().find(|record| {
            seen.get(&record.sequence)
                .is_some_and(|known| *known != digest(record))
        });
        match second {
            Some(record) => Err(RejectReason::ClonedIdentity {
                epoch: batch.epoch,
                sequence: record.sequence,
            }),
            None => Ok(()),
        }
    }

    fn remember_received(&mut self, batch: &SignedBatch) {
        let seen = self
            .received
            .entry((batch.author, batch.epoch))
            .or_default();
        for record in &batch.records {
            seen.entry(record.sequence)
                .or_insert_with(|| digest(record));
        }
        while seen.len() > RECEIVED_WINDOW {
            seen.pop_first();
        }
    }

    /// Keeps a record this device signed, for [`Planner::check_own_batch`].
    pub(super) fn remember_issued(&mut self, record: &FileRecord) {
        self.issued.insert(record.sequence, record.clone());
        while self.issued.len() > ISSUED_LIMIT {
            self.issued.pop_first();
        }
    }

    /// During a resync, a valid batch of this device's own in a newer epoch is most likely
    /// its own from before the index was lost, relayed back: a store recreated while the clock
    /// was behind can pick an epoch below its old ones. The planner moves past that epoch
    /// instead of stopping as a clone, and the batch is then merged like any older own batch.
    /// Outside a resync the same batch still stops the folder.
    fn adopt_epoch_above(&mut self, seen: u64, out: &mut Vec<Command>) {
        let Some(epoch) = seen.checked_add(1) else {
            return;
        };
        self.config.epoch = epoch;
        self.next_seq = 1;
        self.issued.clear();
        out.push(Command::RaiseEpoch { seen, epoch });
    }

    /// A batch with this device's identity in its current epoch or a newer one. Peers relay
    /// this device's own batches back to it, which is fine; one it did not sign means another
    /// device holds its key (decision 30), so the folder stops, and stays stopped across
    /// restarts. Detected: a newer epoch, a sequence never issued, or a record that differs
    /// from the one this device signed at that sequence (it keeps the last [`ISSUED_LIMIT`]).
    fn check_own_batch(&mut self, batch: &SignedBatch, out: &mut Vec<Command>) {
        let differs = |record: &FileRecord| {
            self.issued
                .get(&record.sequence)
                .is_some_and(|mine| mine != record)
        };
        let cloned = batch.records.iter().find(|record| {
            batch.epoch > self.config.epoch || record.sequence >= self.next_seq || differs(record)
        });
        let Some(record) = cloned else {
            return;
        };
        let reason = RejectReason::ClonedIdentity {
            epoch: batch.epoch,
            sequence: record.sequence,
        };
        reject(batch, reason, out);
        self.stop(PauseReason::ClonedIdentity, out);
    }
}
