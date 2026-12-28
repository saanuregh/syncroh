// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What this device acknowledges (M2 decision 3): per author and epoch, the sequences below
//! which every received record is committed to the index.
//!
//! Records do not name the batch that delivered them, so each admitted record's sequence is
//! remembered with its path until no uncommitted record is left at that path: none waiting,
//! failed, in a step, blocked, held by the guard, held unmerged (decision 68), awaiting a scan
//! (`LocalState::NeedsScan`), or held out of sync. A whole path counts, because merging
//! replaces a record with one carrying another sequence; that only delays an acknowledgement. A
//! batch refused or not merged (as one with a counter too far ahead) stays uncommitted from its
//! first new sequence until a spec change fetches it again. While this device holds an orphan
//! tombstone at a path where it cannot publish a live merge, other authors' current base epochs
//! are omitted from [`Planner::committed_progress`] until those tombstones are dropped
//! ([`super::history`]).

use std::collections::BTreeSet;

use super::{Planner, UncommittedSequence};
use crate::crypto::Fingerprint;
use crate::index::{FileRecord, LocalState, SignedBatch};
use crate::paths::NfcPath;

impl Planner {
    /// Per author and epoch, the next sequence `S` such that every record of that author and
    /// epoch below `S` is committed to the index, with this device's own current epoch at
    /// its next sequence. Never above what [`Planner::batch_request`] lists, and never lower
    /// than before in the same planner epoch ([`Planner::epoch`]), which an index reset or a
    /// compaction changes. Epochs a base replaced are left out.
    pub fn committed_progress(&self) -> Vec<(Fingerprint, u64, u64)> {
        let hold_bases = self.bases.keys().any(|author| *author != self.me)
            && self.has_non_publisher_orphan_tombstone();
        let mut progress: Vec<(Fingerprint, u64, u64)> = self
            .progress
            .iter()
            .flat_map(|(&author, epochs)| {
                let held_base = (hold_bases && author != self.me)
                    .then(|| {
                        self.bases
                            .get(&author)
                            .and_then(|base| base.replaced_epoch.checked_add(1))
                    })
                    .flatten();
                epochs
                    .iter()
                    .filter(move |&(&epoch, _)| Some(epoch) != held_base)
                    .map(move |(&epoch, &next)| {
                        let first_uncommitted =
                            self.first_uncommitted(author, epoch).unwrap_or(next);
                        (author, epoch, next.min(first_uncommitted))
                    })
            })
            .collect();
        if !progress
            .iter()
            .any(|&(author, epoch, _)| author == self.me && epoch == self.config.epoch)
        {
            progress.push((self.me, self.config.epoch, self.next_seq));
            progress.sort();
        }
        progress
    }

    /// The lowest sequence of `author` in `epoch` not yet committed to the index.
    pub(super) fn first_uncommitted(&self, author: Fingerprint, epoch: u64) -> Option<u64> {
        self.uncommitted
            .get(&(author, epoch))
            .and_then(|sequences| sequences.keys().next().copied())
    }

    /// The epoch this device signs and acknowledges in.
    pub fn epoch(&self) -> u64 {
        self.config.epoch
    }

    /// Records of `batch` from `skip` on were merged; each stays uncommitted while a record
    /// waits at its path.
    pub(super) fn note_merged(&mut self, batch: &SignedBatch, skip: usize) {
        let sequences = self
            .uncommitted
            .entry((batch.author, batch.epoch))
            .or_default();
        for record in batch.records.iter().skip(skip) {
            sequences.insert(record.sequence, Some(record.path.clone()));
        }
    }

    /// The records of `batch` from `skip` on were not merged though progress moved past them.
    pub(super) fn note_not_merged(&mut self, batch: &SignedBatch, skip: usize) {
        let Some(first) = batch.records.get(skip) else {
            return;
        };
        let sequences = self
            .uncommitted
            .entry((batch.author, batch.epoch))
            .or_default();
        sequences.insert(first.sequence, None);
    }

    /// The author's progress in `epoch` was rewound to `at` to fetch refused batches again;
    /// those are judged again when they arrive.
    pub(super) fn forget_not_merged(&mut self, author: Fingerprint, epoch: u64, at: u64) {
        if let Some(sequences) = self.uncommitted.get_mut(&(author, epoch)) {
            sequences.retain(|&sequence, path| sequence < at || path.is_some());
        }
    }

    /// Forgets the merged sequences at paths where nothing uncommitted is left.
    pub(super) fn prune_committed(&mut self) {
        let any_merged = self
            .uncommitted
            .values()
            .flat_map(|sequences| sequences.values())
            .any(Option::is_some);
        if !any_merged {
            return;
        }
        let mut uncommitted = std::mem::take(&mut self.uncommitted);
        {
            let waiting: BTreeSet<&NfcPath> = self
                .pending_records()
                .chain(self.out_of_sync_records())
                .map(|record| &record.path)
                .collect();
            for sequences in uncommitted.values_mut() {
                sequences.retain(|_, path| {
                    path.as_ref().is_none_or(|path| {
                        waiting.contains(path)
                            || self
                                .index
                                .get(path)
                                .is_some_and(|entry| entry.local == LocalState::NeedsScan)
                    })
                });
            }
        }
        uncommitted.retain(|_, sequences| !sequences.is_empty());
        self.uncommitted = uncommitted;
    }

    /// Remote records accepted but not yet committed: waiting, failed, in a step, blocked,
    /// held unmerged or held by the guard. Out-of-sync records are apart.
    pub(super) fn pending_records(&self) -> impl Iterator<Item = &FileRecord> {
        self.waiting
            .values()
            .flatten()
            .chain(self.failed.values().flat_map(|failed| &failed.records))
            .chain(self.ops.values().filter_map(|op| op.source.as_ref()))
            .chain(self.blocked.values().map(|step| &step.source))
            .chain(self.unmerged_records())
            .chain(self.held.values().filter_map(|held| match held {
                super::Held::Remote(step) => Some(&step.source),
                super::Held::LocalDelete => None,
            }))
    }

    pub(super) fn saved_uncommitted(&self) -> Vec<UncommittedSequence> {
        self.uncommitted
            .iter()
            .flat_map(|(&(author, epoch), sequences)| {
                sequences
                    .iter()
                    .map(move |(&sequence, path)| UncommittedSequence {
                        author,
                        epoch,
                        sequence,
                        path: path.clone(),
                    })
            })
            .collect()
    }

    pub(super) fn restore_uncommitted(&mut self, saved: Vec<UncommittedSequence>) {
        for item in saved {
            self.uncommitted
                .entry((item.author, item.epoch))
                .or_default()
                .insert(item.sequence, item.path);
        }
    }
}
