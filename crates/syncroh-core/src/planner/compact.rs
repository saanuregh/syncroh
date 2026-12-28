// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compaction (M2 decision 2): each device replaces its own history with a base, and learns
//! the bases of the other authors.
//!
//! This device compacts its current epoch once every counted member acknowledged all of it
//! and more than [`PlannerConfig::compact_min_records`] of its records there are no longer the
//! index's record. Counted means a member of the folder that is not absent (silent past the
//! spec's absence limit, M2 decision 4). It compacts only while it runs normally: not while
//! pulling or resyncing after an index reset, not while the delete guard holds deletes, and
//! not on a send-only device while incoming records are held out of sync.
//!
//! The base is epoch `E + 1` from sequence 1, holding each record this device signed (in `E`
//! or an older epoch of its own) that is still the index's record (unless it is a prunable
//! tombstone, see [`super::history`]), or that an unsigned merge in the index includes, since
//! that merge needs it; the first batch carries [`BaseInfo`]. A record another author
//! superseded, or a tombstone ready to prune, is left out. While the spec bars this device
//! from a path whose record it still states, it does not compact: receivers would refuse the
//! base, and leaving the record out would orphan it. Before the base is sent the driver stores
//! the planner state and the base in one commit, which also archives the replaced epochs
//! (`Command::SendBatch`).
//!
//! A device that admits a base of an author forgets that author's replaced epochs and refuses
//! their batches from then on; a base it refuses under its spec changes nothing. It merges the
//! base like any batch, whether it held all of the replaced epoch, part of it or none: records
//! it lacks that the base left out were replaced by another author's record, which it gets
//! from that author, or by a tombstone since pruned;
//! records it holds that no unreplaced epoch states any more are orphans ([`super::history`]).
//!
//! [`PlannerConfig::compact_min_records`]: super::PlannerConfig::compact_min_records

use std::time::Duration;

use super::{Command, MemberAck, Phase, Planner, StatusEvent};
use crate::ack::AckedProgress;
use crate::crypto::Fingerprint;
use crate::index::{BaseInfo, FileRecord, MAX_BATCH_RECORDS, SignedBatch};

/// How many superseded records of its current epoch a device waits for before compacting it.
pub const COMPACT_MIN_RECORDS: u64 = 256;

impl Planner {
    pub(super) fn on_acks(&mut self, now: Duration, acks: Vec<MemberAck>, out: &mut Vec<Command>) {
        self.member_acks = Some(acks);
        self.compact(out);
        self.prune_history(now, out);
    }

    /// The folder's other members that count, with what each acknowledged; a member never
    /// heard counts with nothing acknowledged.
    pub(super) fn counted_members(&self) -> Vec<(Fingerprint, Vec<AckedProgress>)> {
        let acks = self.member_acks.as_deref().unwrap_or_default();
        self.members
            .iter()
            .filter(|member| **member != self.me)
            .filter_map(
                |member| match acks.iter().find(|ack| ack.member == *member) {
                    Some(ack) if ack.absent => None,
                    Some(ack) => Some((*member, ack.progress.clone())),
                    None => Some((*member, Vec::new())),
                },
            )
            .collect()
    }

    /// Counted members that have not acknowledged every record of this device's current
    /// epoch, which compaction waits for; empty until the first [`super::Event::Acks`].
    pub fn compaction_waits(&self) -> Vec<Fingerprint> {
        if self.member_acks.is_none() {
            return Vec::new();
        }
        let epoch = self.config.epoch;
        self.counted_members()
            .into_iter()
            .filter(|(_, progress)| {
                !progress.iter().any(|acked| {
                    acked.author == self.me
                        && acked.epoch == epoch
                        && acked.next_seq >= self.next_seq
                })
            })
            .map(|(member, _)| member)
            .collect()
    }

    /// Members of the folder silent past the absence limit, from the last
    /// [`super::Event::Acks`].
    pub fn absent_members(&self) -> Vec<Fingerprint> {
        let acks = self.member_acks.as_deref().unwrap_or_default();
        acks.iter()
            .filter(|ack| ack.absent && self.members.contains(&ack.member))
            .map(|ack| ack.member)
            .collect()
    }

    /// The epochs of `author` up to the returned one were replaced by a base.
    pub(super) fn replaced_through(&self, author: &Fingerprint) -> Option<u64> {
        self.bases.get(author).map(|base| base.replaced_epoch)
    }

    /// A verified base of `author`. An older one than known changes nothing; a base of this
    /// device's current epoch or a newer one is not its own, and is left to the clone check.
    pub(super) fn learn_base(&mut self, author: Fingerprint, base: BaseInfo) {
        let known = self
            .bases
            .get(&author)
            .is_some_and(|known| known.replaced_epoch >= base.replaced_epoch);
        if known || (author == self.me && base.replaced_epoch >= self.config.epoch) {
            return;
        }
        self.bases.insert(author, base);
        self.forget_replaced(author, base.replaced_epoch);
    }

    fn may_compact(&self) -> bool {
        self.phase == Phase::Running
            && self.guard.paused_by().is_none()
            && self.out_of_sync.is_empty()
            && self.member_acks.is_some()
            && self.compaction_waits().is_empty()
    }

    fn compact(&mut self, out: &mut Vec<Command>) {
        if !self.may_compact() {
            return;
        }
        let epoch = self.config.epoch;
        // A record this device may no longer write would make every receiver refuse the
        // base, and leaving it out would make it an orphan everywhere; wait for the spec.
        let barred = self.own_records.values().any(|(_, own)| {
            self.still_stated(own) && !self.allowed(&self.me, &own.path, own.deleted)
        });
        // An own record the index neither holds nor supersedes, at a path still busy (being
        // fetched again after a reset, or failed), may yet be the index's record.
        let undecided = self.own_records.values().any(|(_, own)| {
            !self.still_stated(own) && !self.superseded(own) && !self.quiet_at(&own.path)
        });
        if barred || undecided {
            return;
        }
        let counted = self.counted_members();
        let can_prune = self.refused.is_empty()
            && self.authorizer.is_some()
            && self.bases_complete()
            && self.caught_up(&counted)
            && self.bases_learned(&counted);
        let kept: Vec<(u64, FileRecord)> = self
            .own_records
            .values()
            .filter(|(_, own)| {
                self.still_stated(own) && !(can_prune && self.prunable_tombstone(own, &counted))
            })
            .cloned()
            .collect();
        let kept_here = kept
            .iter()
            .filter(|(signed_in, _)| *signed_in == epoch)
            .count();
        let superseded = self
            .next_seq
            .saturating_sub(1)
            .saturating_sub(u64::try_from(kept_here).unwrap_or(u64::MAX));
        if superseded <= self.config.compact_min_records {
            return;
        }
        let Some(new_epoch) = epoch.checked_add(1) else {
            return;
        };
        let kept: Vec<FileRecord> = kept
            .into_iter()
            .zip(1u64..)
            .map(|((_, own), sequence)| FileRecord { sequence, ..own })
            .collect();
        let base = BaseInfo {
            replaced_epoch: epoch,
            final_seq: self.next_seq,
            records: u64::try_from(kept.len()).unwrap_or(u64::MAX),
        };
        let Some(batches) = self.sign_base(&kept, base, new_epoch, out) else {
            return;
        };
        for record in &kept {
            if let Some(entry) = self.index.get_mut(&record.path)
                && entry.record.version == record.version
            {
                entry.record.sequence = record.sequence;
            }
        }
        self.forget_replaced(self.me, epoch);
        self.config.epoch = new_epoch;
        self.next_seq = base.records.saturating_add(1);
        self.issued.clear();
        for record in &kept {
            self.remember_issued(record);
        }
        self.note_own(new_epoch, &kept);
        self.note_sources(self.me, new_epoch, &kept);
        self.bases.insert(self.me, base);
        out.extend(batches.into_iter().map(Command::SendBatch));
        out.push(Command::Report(StatusEvent::Compacted {
            replaced_epoch: epoch,
            records: base.records,
        }));
    }

    /// A record this device signed that its next base keeps: still the index's record, or one
    /// an unsigned merge in the index includes. The index may hold it with another sequence
    /// (a base's copy) or mtime (adopted by identical content on a send-only device), so the
    /// version, which only this signed record carries, tells it.
    fn still_stated(&self, own: &FileRecord) -> bool {
        self.index.get(&own.path).is_some_and(|entry| {
            let current = &entry.record;
            current.version == own.version
                || (current.sequence == 0 && own.version.seen_by(&current.version))
        })
    }

    /// The index holds a newer record than `own` at its path.
    fn superseded(&self, own: &FileRecord) -> bool {
        self.index.get(&own.path).is_some_and(|entry| {
            own.version.seen_by(&entry.record.version) && entry.record.version != own.version
        })
    }

    fn sign_base(
        &self,
        records: &[FileRecord],
        base: BaseInfo,
        epoch: u64,
        out: &mut Vec<Command>,
    ) -> Option<Vec<SignedBatch>> {
        let folder = || self.config.folder.clone();
        let (first, rest) = records.split_at(records.len().min(MAX_BATCH_RECORDS));
        let mut signed = vec![SignedBatch::sign_base(
            &self.key,
            &self.config.cluster_id,
            folder(),
            first.to_vec(),
            base,
        )];
        for chunk in rest.chunks(MAX_BATCH_RECORDS) {
            signed.push(SignedBatch::sign(
                &self.key,
                &self.config.cluster_id,
                folder(),
                epoch,
                chunk[0].sequence,
                chunk.to_vec(),
            ));
        }
        match signed.into_iter().collect::<Result<Vec<_>, _>>() {
            Ok(batches) => Some(batches),
            Err(error) => {
                out.push(Command::Report(StatusEvent::SigningFailed {
                    message: error.to_string(),
                }));
                None
            }
        }
    }
}
