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
//!   keeps while it is still the index's record and not a prunable tombstone ([`super::compact`]).
//!
//! Tombstones are pruned in two phases so non-publishing devices (receive-only members, paths
//! forbidden by policy, ignored paths, or unrepresentable names) drop them before writers can
//! recreate the path without the tombstone's counters:
//!
//! 1. Author compaction: once every source epoch still served delivered only copies of the
//!    tombstone, every counted member acknowledged everything this device received of those
//!    epochs, and every counted member learned every known base, the tombstone's author omits
//!    it from its next base, leaving its `sources` empty while keeping the index entry.
//! 2. Orphan cleanup: non-publishers drop orphan tombstones (and clean orphan live files) once
//!    bases are complete and caught up, holding back other authors' base acknowledgements until
//!    those orphan tombstones are gone; publishers drop orphans only once every counted member
//!    learned every known base (`bases_learned`).
//!
//! Nothing is pruned or cleaned up while this device remembers a refused batch or lacks a
//! loaded policy: a policy change fetches refused batches again, and one may hold a live
//! version the dropped record replaced, at a path it does not name ([`super::RefusedBatch`]
//! keeps only the first refused path). A base that replaces the batch's epoch drops the entry.
//!
//! A path whose sources were all replaced by complete bases that left it out is an orphan:
//! none of the authors that wrote it still states it, because a newer record replaced it or
//! its tombstone was compacted out. The base is the author's full state, so the index drops
//! it, and a present file goes to the trash as an incoming delete. That waits until this
//! device has received everything a counted member acknowledged, so a newer record that
//! replaced it is here first.

use std::collections::BTreeMap;
use std::time::Duration;

use super::{Command, Phase, Planner, Step};
use crate::ack::AckedProgress;
use crate::crypto::Fingerprint;
use crate::guard::DeleteSource;
use crate::index::{FileRecord, IndexEntry, LocalState};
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
    pub(super) fn bases_complete(&self) -> bool {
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

    /// Every counted member acknowledged the base epoch of every base this device knows.
    pub(super) fn bases_learned(&self, counted: &[(Fingerprint, Vec<AckedProgress>)]) -> bool {
        self.bases.iter().all(|(author, base)| {
            let epoch = base.replaced_epoch.saturating_add(1);
            counted.iter().all(|(member, progress)| {
                member == author
                    || progress
                        .iter()
                        .any(|acked| acked.author == *author && acked.epoch == epoch)
            })
        })
    }

    /// Whether this device could publish a live record (or live merge resolution) at `path`.
    /// A device that cannot must drop orphan tombstones before acknowledging the base that
    /// left them out, so writers drop them only after it has.
    pub(super) fn can_publish_live(&self, path: &NfcPath, entry: &IndexEntry) -> bool {
        entry.local == LocalState::Present
            && self.allowed(&self.me, path, false)
            && !self.config.is_ignored.matches(path, entry.record.kind)
    }

    /// Whether this device still holds an orphan tombstone at a path where it cannot publish a
    /// live merge. While true, other authors' current base epochs are held back from
    /// [`Planner::committed_progress`].
    pub(super) fn has_non_publisher_orphan_tombstone(&self) -> bool {
        self.index.iter().any(|(path, entry)| {
            entry.record.deleted
                && self.sources.get(path).is_some_and(BTreeMap::is_empty)
                && !self.can_publish_live(path, entry)
        })
    }

    /// Whether `own`, a tombstone this device signed, is safe to omit from its next base: every
    /// source epoch still served delivered only copies of it, and every counted member
    /// acknowledged everything this device holds of those epochs.
    pub(super) fn prunable_tombstone(
        &self,
        own: &FileRecord,
        counted: &[(Fingerprint, Vec<AckedProgress>)],
    ) -> bool {
        if !own.deleted || !self.quiet_at(&own.path) {
            return false;
        }
        let current_matches = self.index.get(&own.path).is_some_and(|entry| {
            entry.record.deleted
                && entry.record.version == own.version
                && entry.local != LocalState::NeedsScan
        });
        if !current_matches {
            return false;
        }
        let Some(sources) = self.sources.get(&own.path).filter(|s| !s.is_empty()) else {
            return false;
        };
        let acked = |progress: &[AckedProgress], author: Fingerprint, epoch: u64| {
            progress
                .iter()
                .find(|acked| acked.author == author && acked.epoch == epoch)
                .map_or(0, |acked| acked.next_seq)
        };
        sources.values().all(|oldest| *oldest == own.version)
            && sources.keys().all(|&(author, epoch)| {
                let held = self.received_through(author, epoch);
                counted
                    .iter()
                    .all(|(_, progress)| acked(progress, author, epoch) >= held)
            })
    }

    /// This device holds everything of an unreplaced epoch that a counted member acknowledged.
    pub(super) fn caught_up(&self, counted: &[(Fingerprint, Vec<AckedProgress>)]) -> bool {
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

    /// For every other author's known base, either that author (when counted) acknowledged its
    /// base epoch or newer — so `caught_up` covers every record it held when omitting superseded
    /// entries — or, when that author is absent, some counted member acknowledged the base epoch
    /// (or no other member is counted).
    fn base_authors_heard(&self, counted: &[(Fingerprint, Vec<AckedProgress>)]) -> bool {
        self.bases
            .iter()
            .filter(|(author, _)| **author != self.me)
            .all(|(author, base)| {
                let epoch = base.replaced_epoch.saturating_add(1);
                let has_base = |progress: &[AckedProgress]| {
                    progress
                        .iter()
                        .any(|acked| acked.author == *author && acked.epoch >= epoch)
                };
                match counted.iter().find(|(member, _)| member == author) {
                    Some((_, progress)) => has_base(progress),
                    None => {
                        counted.is_empty() || counted.iter().any(|(_, progress)| has_base(progress))
                    }
                }
            })
    }

    /// Cleans up orphans whose every source epoch was replaced by a complete base; see the
    /// module. Non-publishers clean orphans once bases are complete, caught up, and base
    /// authors have been heard in their base epoch, before acknowledging the base; publishers
    /// wait until every counted member learned every known base.
    pub(super) fn prune_history(&mut self, now: Duration, out: &mut Vec<Command>) {
        if self.phase != Phase::Running
            || self.member_acks.is_none()
            || !self.refused.is_empty()
            || self.authorizer.is_none()
        {
            return;
        }
        let counted = self.counted_members();
        if !self.bases_complete() || !self.caught_up(&counted) {
            return;
        }
        let bases_learned = self.bases_learned(&counted);
        if !bases_learned && !self.base_authors_heard(&counted) {
            return;
        }
        let mut orphans = Vec::new();
        for (path, entry) in &self.index {
            let Some(sources) = self.sources.get(path) else {
                continue;
            };
            if !sources.is_empty() || !self.quiet_at(path) || entry.local == LocalState::NeedsScan {
                continue;
            }
            if bases_learned || !self.can_publish_live(path, entry) {
                orphans.push(path.clone());
            }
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
