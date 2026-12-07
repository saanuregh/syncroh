// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the planner remembers of the history behind its index (M2 decisions 2 and 5).
//!
//! - Sources: per path, every author epoch whose batches delivered a record there, with the
//!   version of the first such record, until a base of that author replaces the epoch. A path
//!   whose every source was replaced keeps an empty set; a path with no entry is unknown and
//!   never pruned.
//! - Own records: per path, the newest record this device signed there, which its next base
//!   keeps while it is still the index's record ([`super::compact`]).
//!
//! A tombstone is pruned from the index when every source epoch still served delivered only
//! copies of it (so no served batch holds a record it dominates), every counted member
//! acknowledged everything this device received of those epochs, and every counted member
//! learned every base this device knows (so none of them serves a replaced epoch). A
//! send-only member holds the tombstone out of sync rather than committing it, so its
//! acknowledgement stays below it.
//!
//! Nothing is pruned or cleaned up while this device remembers a refused batch: a policy
//! change fetches it again, and it may hold a live version the dropped record replaced, at a
//! path it does not name ([`super::RefusedBatch`] keeps only the first refused path). A base
//! that replaces the batch's epoch drops the entry.
//!
//! A path whose sources were all replaced by complete bases that left it out is an orphan:
//! none of the authors that wrote it still states it, because a newer record replaced it or
//! its tombstone was pruned. The base is the author's full state, so the index drops it, and a
//! present file goes to the trash as an incoming delete. That waits until this device has
//! received everything a counted member acknowledged, so a newer record that replaced it is
//! here first.

use std::time::Duration;

use super::{Command, Phase, Planner, Step};
use crate::crypto::Fingerprint;
use crate::guard::DeleteSource;
use crate::index::{FileRecord, LocalState};
use crate::paths::NfcPath;

impl Planner {
    /// Records admitted from `author`'s batch in `epoch`.
    pub(super) fn note_sources(&mut self, author: Fingerprint, epoch: u64, records: &[FileRecord]) {
        for record in records {
            self.sources
                .entry(record.path.clone())
                .or_default()
                .entry((author, epoch))
                .or_insert_with(|| record.version.clone());
        }
    }

    /// Records this device signed in `epoch`, now or before an index reset.
    pub(super) fn note_own(&mut self, epoch: u64, records: &[FileRecord]) {
        for record in records {
            let newer = self
                .own_records
                .get(&record.path)
                .is_none_or(|(known, own)| (*known, own.sequence) < (epoch, record.sequence));
            if newer {
                self.own_records
                    .insert(record.path.clone(), (epoch, record.clone()));
            }
        }
    }

    /// Forgets `author`'s epochs up to `through`, which a base replaced.
    pub(super) fn forget_replaced(&mut self, author: Fingerprint, through: u64) {
        let kept = |key: &(Fingerprint, u64)| key.0 != author || key.1 > through;
        if let Some(epochs) = self.progress.get_mut(&author) {
            epochs.retain(|&epoch, _| epoch > through);
            if epochs.is_empty() {
                self.progress.remove(&author);
            }
        }
        self.uncommitted.retain(|key, _| kept(key));
        self.received.retain(|key, _| kept(key));
        self.gap_requests.retain(|key, _| kept(key));
        self.refused
            .retain(|refused| kept(&(refused.author, refused.epoch)));
        for sources in self.sources.values_mut() {
            sources.retain(|key, _| kept(key));
        }
        if author == self.me {
            self.own_records.retain(|_, (epoch, _)| *epoch > through);
        }
    }

    /// Drops every trace of `path`, whose record no served batch states any more.
    fn drop_path(&mut self, path: &NfcPath) {
        self.index.remove(path);
        self.sources.remove(path);
        self.own_records.remove(path);
        self.resync_paths.remove(path);
    }

    /// Nothing waits or runs at `path`, so its index record is all this device holds there. A
    /// refused local change does not count: it keeps its own record, and a device that kept
    /// the pruned tombstone under it could not take a later delete the others sign without it.
    pub(super) fn quiet_at(&self, path: &NfcPath) -> bool {
        self.settled(path)
            && !self.waiting.contains_key(path)
            && !self.unmerged.contains_key(path)
            && !self.failed.contains_key(path)
            && !self.out_of_sync.contains_key(path)
            && !self
                .resolutions
                .iter()
                .any(|entry| &entry.record.path == path)
    }

    /// The next sequence this device holds of `author` in `epoch`; its own current epoch at
    /// its next sequence.
    fn received_through(&self, author: Fingerprint, epoch: u64) -> u64 {
        if author == self.me && epoch == self.config.epoch {
            return self.next_seq;
        }
        self.progress
            .get(&author)
            .and_then(|epochs| epochs.get(&epoch))
            .copied()
            .unwrap_or(u64::MAX)
    }

    /// Every base of another author is here in full and committed: a later batch of a base
    /// refused or still pending leaves its records without sources, which must not make
    /// them look like orphans.
    fn bases_complete(&self) -> bool {
        self.bases
            .iter()
            .filter(|(author, _)| **author != self.me)
            .all(|(author, base)| {
                let end = base.records.saturating_add(1);
                let Some(epoch) = base.replaced_epoch.checked_add(1) else {
                    return false;
                };
                let first_uncommitted = self.first_uncommitted(*author, epoch).unwrap_or(u64::MAX);
                self.received_through(*author, epoch).min(first_uncommitted) >= end
            })
    }

    /// This device holds everything of an unreplaced epoch that a counted member acknowledged.
    fn caught_up(&self, counted: &[(Fingerprint, Vec<crate::ack::AckedProgress>)]) -> bool {
        counted.iter().all(|(_, progress)| {
            progress.iter().all(|acked| {
                let replaced = self
                    .replaced_through(&acked.author)
                    .is_some_and(|through| acked.epoch <= through);
                acked.author == self.me
                    || replaced
                    || self
                        .progress
                        .get(&acked.author)
                        .and_then(|epochs| epochs.get(&acked.epoch))
                        .map_or(1, |&next| next)
                        >= acked.next_seq
            })
        })
    }

    /// Prunes the tombstones that are safe to drop and cleans up orphans; see the module.
    pub(super) fn prune_history(&mut self, now: Duration, out: &mut Vec<Command>) {
        if self.phase != Phase::Running || self.member_acks.is_none() || !self.refused.is_empty() {
            return;
        }
        let counted = self.counted_members();
        let acked = |progress: &[crate::ack::AckedProgress], author: Fingerprint, epoch: u64| {
            progress
                .iter()
                .find(|acked| acked.author == author && acked.epoch == epoch)
                .map_or(0, |acked| acked.next_seq)
        };
        let bases_learned = self.bases.iter().all(|(author, base)| {
            let epoch = base.replaced_epoch.saturating_add(1);
            counted.iter().all(|(member, progress)| {
                member == author
                    || progress
                        .iter()
                        .any(|acked| acked.author == *author && acked.epoch == epoch)
            })
        });
        if !bases_learned || !self.bases_complete() {
            return;
        }
        let caught_up = self.caught_up(&counted);
        let mut pruned = Vec::new();
        let mut orphans = Vec::new();
        for (path, entry) in &self.index {
            let Some(sources) = self.sources.get(path) else {
                continue;
            };
            if !self.quiet_at(path) {
                continue;
            }
            if sources.is_empty() {
                if caught_up {
                    orphans.push(path.clone());
                }
                continue;
            }
            let record = &entry.record;
            let prunable = record.deleted
                && sources.values().all(|oldest| *oldest == record.version)
                && sources.keys().all(|&(author, epoch)| {
                    let held = self.received_through(author, epoch);
                    counted
                        .iter()
                        .all(|(_, progress)| acked(progress, author, epoch) >= held)
                });
            if prunable {
                pruned.push(path.clone());
            }
        }
        for path in &pruned {
            self.drop_path(path);
        }
        self.clean_orphans(now, orphans, out);
    }

    /// An orphan tombstone, or a record this device does not hold on disk, is dropped; a
    /// present file goes to the trash as an incoming delete, under the delete guard, and its
    /// record is dropped once that commits. A send-only device keeps its live files, as it
    /// keeps every version it did not apply.
    fn clean_orphans(&mut self, now: Duration, orphans: Vec<NfcPath>, out: &mut Vec<Command>) {
        let mut steps = Vec::new();
        for path in orphans {
            let Some(entry) = self.index.get(&path) else {
                continue;
            };
            let record = &entry.record;
            match entry.local {
                _ if record.deleted => self.drop_path(&path),
                LocalState::Ignored | LocalState::Invalid(_) | LocalState::NotStored => {
                    self.drop_path(&path)
                }
                LocalState::Present if !self.send_only => {
                    // Never signed or sent: it only takes the file away here.
                    let gone = FileRecord {
                        deleted: true,
                        size: 0,
                        content: None,
                        symlink_target: None,
                        content_version: record.version.clone(),
                        sequence: 0,
                        ..record.clone()
                    };
                    steps.push(Step::take(gone));
                }
                LocalState::Present | LocalState::NeedsScan => {}
            }
        }
        self.run_steps(now, steps, Some(DeleteSource::Incoming), out);
    }
}
