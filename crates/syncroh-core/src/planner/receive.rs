// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The receive path: admit a signed batch, then merge its records.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{
    AuthorProgress, COUNTER_AHEAD_LIMIT_SECS, Command, Held, Phase, Planner, RejectReason,
    StatusEvent, Step,
};
use crate::conflict::{self, Resolution};
use crate::guard::DeleteSource;
use crate::ignore::{IncomingRoute, route_incoming};
use crate::index::{FileRecord, LocalState, SignedBatch};

impl Planner {
    /// Order: signature, folder, author membership, per-record authorization, counter bound,
    /// epoch and sequence continuity; then merge, ignore routing, name check, directory check
    /// and the guard. A batch is accepted or rejected whole, since it is signed as a unit and a
    /// partly applied batch would leave a hole in the author's sequence.
    pub(super) fn on_batch(&mut self, now: Duration, batch: SignedBatch, out: &mut Vec<Command>) {
        if batch.author == self.me && batch.epoch == self.config.epoch {
            return;
        }
        let admitted = self
            .admit(now, &batch)
            .and_then(|()| self.continuity(&batch));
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
                    _ => {}
                }
                out.push(Command::Report(StatusEvent::BatchRejected {
                    author: batch.author,
                    reason,
                }));
                return;
            }
        };
        self.advance(&batch);
        let records = batch.records.into_iter().skip(skip).collect();
        self.merge_remote(now, records, true, out);
    }

    fn admit(&self, now: Duration, batch: &SignedBatch) -> Result<(), RejectReason> {
        batch
            .verify(&self.config.cluster_root)
            .map_err(|error| RejectReason::BadSignature(error.to_string()))?;
        if batch.folder != self.config.folder {
            return Err(RejectReason::WrongFolder);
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

    /// The number of leading records already received. A newer epoch for the author restarts
    /// at sequence 1; an older one is a replay.
    fn continuity(&self, batch: &SignedBatch) -> Result<usize, RejectReason> {
        let expected = match self.progress.get(&batch.author) {
            Some(progress) if batch.epoch < progress.epoch => {
                return Err(RejectReason::OldEpoch {
                    current: progress.epoch,
                    actual: batch.epoch,
                });
            }
            Some(progress) if batch.epoch == progress.epoch => progress.next_seq,
            _ => 1,
        };
        if batch.first_seq > expected {
            return Err(RejectReason::SequenceGap {
                expected,
                actual: batch.first_seq,
            });
        }
        let seen = usize::try_from(expected - batch.first_seq).unwrap_or(usize::MAX);
        Ok(seen.min(batch.records.len()))
    }

    /// Never moves an author's progress backwards.
    fn advance(&mut self, batch: &SignedBatch) {
        let count = u64::try_from(batch.records.len()).unwrap_or(u64::MAX);
        let end = batch.first_seq.saturating_add(count);
        let fresh = AuthorProgress {
            epoch: batch.epoch,
            next_seq: 1,
        };
        let progress = self.progress.entry(batch.author).or_insert(fresh);
        if batch.epoch < progress.epoch {
            return;
        }
        if batch.epoch > progress.epoch {
            *progress = fresh;
        }
        progress.next_seq = progress.next_seq.max(end);
    }

    /// Merges admitted remote records. Merged records are stored, never re-signed: the batch
    /// check requires every record to be the author's own, and every device computes the same
    /// merge. `check_guard` is false only for deletes the user already confirmed.
    pub(super) fn merge_remote(
        &mut self,
        now: Duration,
        records: Vec<FileRecord>,
        check_guard: bool,
        out: &mut Vec<Command>,
    ) {
        let running = self.phase == Phase::Running;
        let tolerance = self.config.mtime_tolerance_ns;
        let mut steps = Vec::new();
        let mut planned = BTreeSet::new();
        for remote in records {
            let path = remote.path.clone();
            // A newer record replaces a held or blocked step for the same path.
            if matches!(self.held.get(&path), Some(Held::Remote(_))) {
                self.held.remove(&path);
            }
            self.blocked.remove(&path);
            if let Some(failed) = self.failed.remove(&path) {
                let waiting = self.waiting.entry(path).or_default();
                waiting.extend(failed.records);
                waiting.push(remote);
                continue;
            }
            let entry = self.index.get(&path).cloned();
            let present = entry
                .as_ref()
                .is_some_and(|entry| entry.local == LocalState::Present)
                || self.unsent.contains_key(&path);
            if self.ops.contains_key(&path) || planned.contains(&path) || (present && !running) {
                self.waiting.entry(path).or_default().push(remote);
                continue;
            }
            let ignored = route_incoming(&remote, |path| self.config.is_ignored.matches(path))
                == IncomingRoute::RecordOnly;
            let Some(entry) = entry else {
                if ignored {
                    self.store(remote, LocalState::Ignored, None);
                } else if running {
                    planned.insert(path);
                    steps.push(Step::take(remote));
                } else {
                    self.store(remote, LocalState::NeedsScan, None);
                }
                continue;
            };
            let resolution = conflict::resolve(&entry.record, &remote, tolerance);
            if entry.local == LocalState::Present && !ignored {
                if let Some(step) = Step::from_resolution(resolution, remote) {
                    planned.insert(path);
                    steps.push(step);
                }
                continue;
            }
            // Not on disk here: keep the resolved record and touch nothing.
            let record = match resolution {
                Resolution::InSync | Resolution::KeepLocal => continue,
                Resolution::TakeRemote => remote,
                Resolution::Merged(record) | Resolution::Conflict { winner: record, .. } => record,
            };
            let local = if ignored {
                LocalState::Ignored
            } else {
                entry.local
            };
            self.store(record, local, entry.disk_name);
        }
        let guard = check_guard.then_some(DeleteSource::Incoming);
        self.run_steps(now, steps, guard, out);
    }
}
