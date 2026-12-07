// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Admitting a signed batch: signature, membership, authorization, counters, sequence
//! continuity per author and epoch, and the checks for a cloned identity (decision 30).

use std::collections::BTreeMap;
use std::time::Duration;

use super::{
    COUNTER_AHEAD_LIMIT_SECS, Command, ISSUED_LIMIT, PauseReason, Planner, RefusedBatch,
    RejectReason, StatusEvent,
};
use crate::crypto::{Fingerprint, sha384};
use crate::index::{FileRecord, SignedBatch};
use crate::paths::NfcPath;

/// How many record digests per author and epoch are kept to compare relayed batches.
const RECEIVED_WINDOW: usize = 1024;

/// How many refused batches are remembered. One entry per author, epoch, path and kind of
/// change, so an honest author stays far below it; past it newer refusals are not
/// remembered, and fetched again only when an earlier one of the same author and epoch is.
const REFUSED_LIMIT: usize = 4096;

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
    /// Order: signature, folder, an epoch a base replaced, this device's own identity, a
    /// refused cloned author, author
    /// membership, per-record authorization, counter bound, sequence continuity, a second
    /// version of records already received; then merge, ignore routing, name check, directory
    /// check and the guard. A batch is accepted or rejected whole, since it is signed as a unit
    /// and a partly applied batch would leave a hole in the author's sequence. Batches of an
    /// author's older epochs are merged like current ones: records carry their own versions,
    /// so an old record never undoes a newer one. Epochs a base of the author replaced are
    /// refused (M2 decision 2).
    pub(super) fn on_batch(&mut self, now: Duration, batch: SignedBatch, out: &mut Vec<Command>) {
        let checked = batch
            .verify(&self.config.cluster_id)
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
        if let Some(replaced_epoch) = self.replaced_through(&batch.author)
            && batch.epoch <= replaced_epoch
        {
            reject(&batch, RejectReason::Replaced { replaced_epoch }, out);
            return;
        }
        if batch.author == self.me && batch.epoch > self.config.epoch && self.pulling_after_reset()
        {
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
                    RejectReason::SequenceGap { expected, .. } => {
                        let key = (batch.author, batch.epoch);
                        if self.gap_requests.insert(key, expected) != Some(expected) {
                            out.push(Command::RequestBatches(self.batch_request()));
                        }
                    }
                    // Step past a contiguous refused batch, so the author's later batches are
                    // still judged on their own instead of all failing as gaps.
                    RejectReason::Unauthorized { ref path, deleted } => {
                        if let Ok(skip) = self.continuity(&batch) {
                            self.remember_refused(&batch, skip, path, deleted);
                            self.note_not_merged(&batch, skip);
                            self.advance(&batch);
                        }
                    }
                    RejectReason::CounterTooFarAhead { .. } => {
                        if let Ok(skip) = self.continuity(&batch) {
                            self.note_not_merged(&batch, skip);
                            self.advance(&batch);
                        }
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
        self.note_merged(&batch, skip);
        let records: Vec<FileRecord> = batch.records.into_iter().skip(skip).collect();
        self.note_sources(batch.author, batch.epoch, &records);
        if batch.author == self.me {
            self.note_own(batch.epoch, &records);
        }
        // Only an admitted base replaces its author's epochs here: one this device refuses
        // under its spec leaves them, so a refusal never makes the author's records orphans.
        if let Some(base) = batch.base {
            self.learn_base(batch.author, base);
        }
        self.merge_remote(now, records, out);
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

    /// Remembers a refused batch that holds records not yet received, from its first such
    /// record, keeping the earliest per author, epoch, path and kind of change.
    fn remember_refused(
        &mut self,
        batch: &SignedBatch,
        skip: usize,
        path: &NfcPath,
        deleted: bool,
    ) {
        let Some(first) = batch.records.get(skip) else {
            return;
        };
        let same = |refused: &&mut RefusedBatch| {
            refused.author == batch.author
                && refused.epoch == batch.epoch
                && &refused.path == path
                && refused.deleted == deleted
        };
        if let Some(known) = self.refused.iter_mut().find(same) {
            known.first_seq = known.first_seq.min(first.sequence);
        } else if self.refused.len() < REFUSED_LIMIT {
            self.refused.push(RefusedBatch {
                author: batch.author,
                epoch: batch.epoch,
                first_seq: first.sequence,
                path: path.clone(),
                deleted,
            });
        }
    }

    /// After a spec change, rewinds each author's progress to the first refused batch the
    /// policy now allows and asks for the batches again. Records carry their versions, so the
    /// batches accepted after it merge a second time without changing anything; one refused
    /// again is remembered again.
    pub(super) fn refetch_refused(&mut self, out: &mut Vec<Command>) {
        let mut rewind: BTreeMap<(Fingerprint, u64), u64> = BTreeMap::new();
        for refused in &self.refused {
            if self.devices.contains(&refused.author)
                && self.allowed(&refused.author, &refused.path, refused.deleted)
            {
                let at = rewind
                    .entry((refused.author, refused.epoch))
                    .or_insert(refused.first_seq);
                *at = (*at).min(refused.first_seq);
            }
        }
        if rewind.is_empty() {
            return;
        }
        self.refused.retain(|refused| {
            rewind
                .get(&(refused.author, refused.epoch))
                .is_none_or(|&at| refused.first_seq < at)
        });
        for ((author, epoch), at) in rewind {
            self.forget_not_merged(author, epoch, at);
            if let Some(next) = self
                .progress
                .get_mut(&author)
                .and_then(|epochs| epochs.get_mut(&epoch))
            {
                *next = (*next).min(at);
            }
        }
        out.push(Command::RequestBatches(self.batch_request()));
    }

    /// Never moves an author's progress in an epoch backwards; only
    /// [`Planner::refetch_refused`] does.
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
