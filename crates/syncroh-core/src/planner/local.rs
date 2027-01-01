// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local path: turn scan results into this device's signed records.

use std::collections::BTreeSet;
use std::time::Duration;

use super::publish::Change;
use super::receive::publishes;
use super::unmerged::awaits_holding;
use super::{
    Command, DiskState, MetadataPlan, Op, Phase, Planner, ScanResult, ScanScope, ScannedFile,
    StatusEvent, Step,
};
use crate::conflict::{Resolution, Side, conflict_copy_name};
use crate::guard::DeleteSource;
use crate::index::{FileRecord, IndexEntry, Kind, LocalState, MissingAction, VersionVector};
use crate::paths::{InvalidReason, NfcPath};

/// What one scan decided, applied after the whole scan is read.
#[derive(Default)]
struct ScanPlan {
    changes: Vec<Change>,
    /// Steps from the first scan after a reset (decision 62); deletes count as incoming.
    resync_steps: Vec<Step>,
    /// Cluster records to merge against a new local record (decision 43).
    cluster_records: Vec<FileRecord>,
}

impl Planner {
    pub(super) fn on_scan(&mut self, now: Duration, mut scan: ScanResult, out: &mut Vec<Command>) {
        let resync = match self.phase {
            Phase::Pulling | Phase::Stopped => return,
            Phase::AwaitingScan { .. } if scan.scope != ScanScope::Full => return,
            Phase::AwaitingScan { resync } => resync,
            Phase::Running => false,
        };
        self.phase = Phase::Running;
        self.clear_unstored_exec(&mut scan);
        for path in &scan.unknown {
            out.push(Command::Report(StatusEvent::NotScanned {
                path: path.clone(),
            }));
        }
        let cancelled = self.drop_fetches_overtaken(&scan);
        let finished = self.finished_during(&scan);
        let mut parked = self.check_failed(&scan, out);
        parked.extend(finished.iter().cloned());
        if !finished.is_empty() {
            out.push(Command::Rescan(ScanScope::Paths(
                finished.into_iter().collect(),
            )));
        }
        let mut plan = ScanPlan::default();
        let mut seen = BTreeSet::new();
        for file in std::mem::take(&mut scan.found) {
            seen.insert(file.path.clone());
            let unhashed = file.kind == Kind::File && file.content.is_none();
            let needs_scan = self
                .index
                .get(&file.path)
                .is_some_and(|entry| entry.local == LocalState::NeedsScan);
            if unhashed && resync && needs_scan {
                self.resync_paths.insert(file.path.clone());
            }
            // Nothing below a step in flight is recorded: storage may move it with the
            // directory (see `DiskState`); it is rescanned once the step is done.
            if self.ancestor_busy(&file.path) {
                self.deferred_scans.insert(file.path.clone());
                continue;
            }
            if unhashed
                || parked.contains(&file.path)
                || self.config.is_ignored.matches(&file.path, file.kind)
                || self.ops.contains_key(&file.path)
            {
                continue;
            }
            self.release_local_delete(&file.path);
            let resync = self.resync_paths.remove(&file.path) || resync;
            match self.index.get(&file.path).map(|entry| entry.local) {
                // An invalid name that exists on disk after all, as when the clash that ruled it
                // out was a step that then failed, merges like a first sync.
                Some(LocalState::NeedsScan | LocalState::Invalid(_)) => {
                    self.scan_unknown(now, file, resync, &mut plan, out)
                }
                Some(LocalState::NotStored | LocalState::Ignored) => {}
                Some(LocalState::Present) | None => {
                    self.scan_known(now, file, resync, &mut plan, out)
                }
            }
        }

        // A path to pull gets the newest record waiting for it, not the one it had.
        let to_pull: Vec<NfcPath> = self
            .index
            .iter()
            .filter(|(path, entry)| {
                entry.missing_on_disk() == MissingAction::Pull
                    && self.waiting.contains_key(*path)
                    && !seen.contains(*path)
                    && scan.covers(path)
                    && !parked.contains(*path)
                    && !self.ops.contains_key(*path)
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in &to_pull {
            self.fold_waiting(path);
        }
        let mut deletes = Vec::new();
        let mut pulls = Vec::new();
        let mut confirmed_deleted = Vec::new();
        let mut refused = Vec::new();
        let mut ignored = Vec::new();
        for (path, entry) in &self.index {
            let skip = seen.contains(path)
                || parked.contains(path)
                || !scan.covers(path)
                || self.ops.contains_key(path)
                || self.ancestor_busy(path);
            if skip {
                continue;
            }
            match entry.missing_on_disk() {
                // The folder was on another filesystem before: no user deleted this symlink.
                MissingAction::Tombstone if self.refused_kind(&entry.record).is_some() => {
                    refused.push(path.clone());
                }
                // Ignored while its step was under way. The scan leaves it out, so nobody deleted it.
                MissingAction::Tombstone
                    if self.config.is_ignored.matches(path, entry.record.kind) =>
                {
                    ignored.push(path.clone());
                }
                MissingAction::Tombstone if self.on_disk(path) => deletes.push(path.clone()),
                MissingAction::Pull => pulls.push(Step::take(entry.record.clone())),
                MissingAction::Leave
                    if entry.local == LocalState::NeedsScan
                        && entry.record.deleted
                        && self.settled(path)
                        && !self.unmerged.contains_key(path)
                        && !self.failed.contains_key(path)
                        && !self.has_present_children(path) =>
                {
                    confirmed_deleted.push(path.clone());
                }
                MissingAction::Tombstone | MissingAction::Leave => {}
            }
        }
        for path in confirmed_deleted {
            if let Some(entry) = self.index.get_mut(&path) {
                entry.local = LocalState::Present;
            }
        }
        for path in ignored {
            if let Some(entry) = self.index.get_mut(&path) {
                entry.local = LocalState::Ignored;
            }
        }
        for path in refused {
            if let Some(entry) = self.index.get_mut(&path) {
                let reason = InvalidReason::NoSymlinks;
                entry.local = LocalState::Invalid(reason);
                out.push(Command::Report(StatusEvent::NameSkipped { path, reason }));
            }
        }
        if resync {
            // Decision 62 keeps applying where this first scan could not look, until a scan
            // there sees the path.
            let unseen: Vec<NfcPath> = self
                .index
                .iter()
                .filter(|(path, entry)| entry.local == LocalState::NeedsScan && !scan.covers(path))
                .map(|(path, _)| path.clone())
                .collect();
            self.resync_paths.extend(unseen);
        }
        self.resync_paths
            .retain(|path| seen.contains(path) || !scan.covers(path));
        // A refused version of a path the cluster no longer has is simply gone.
        let gone: Vec<NfcPath> = self
            .unsent
            .iter()
            .filter(|(path, record)| {
                !record.deleted
                    && !seen.contains(*path)
                    && scan.covers(path)
                    && !deletes.contains(path)
                    && !self.ancestor_busy(path)
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in gone {
            self.unsent.remove(&path);
        }

        self.local_deletes(now, deletes, out);
        self.commit_local(plan.changes, out);
        self.run_steps(now, pulls, None, out);
        self.run_steps(now, plan.resync_steps, Some(DeleteSource::Incoming), out);
        self.merge_remote(now, plan.cluster_records, out);
        if scan.scope == ScanScope::Full {
            self.settle_tree_conflicts(now, out);
            self.resume_copy_waits(out);
        }
        self.cancel_unwanted(cancelled, out);
        if self.send_only {
            self.recheck_out_of_sync(&scan);
        }
        let pulling = self.pulling_after_reset();
        let resync_paths = &self.resync_paths;
        self.known_records
            .retain(|path, _| pulling || resync_paths.contains(path));
    }

    /// A path that is present here, or new.
    fn scan_known(
        &mut self,
        now: Duration,
        file: ScannedFile,
        resync: bool,
        plan: &mut ScanPlan,
        out: &mut Vec<Command>,
    ) {
        if let Some(disk) = self.on_disk_record(&file.path)
            && self.unchanged(disk, &file)
        {
            return;
        }
        if self.commit_waiting_match(&file, out) {
            return;
        }
        let record = self.index.get(&file.path).map(|entry| entry.record.clone());
        match record {
            None if self.out_of_sync.contains_key(&file.path) => {
                if let Some(file) = self.scanned_beside_held(file, resync) {
                    self.push_new(now, file, None, &mut plan.changes, out);
                }
            }
            None => self.push_new(now, file, None, &mut plan.changes, out),
            Some(record) if record.deleted => {
                self.push_new(now, file, Some(&record), &mut plan.changes, out);
            }
            Some(record) if self.unchanged(&record, &file) => {
                // Back to the synced version after a refused change.
                self.unsent.remove(&file.path);
            }
            Some(record) => {
                if let Some(change) = self.local_change(now, &record, &file, out) {
                    plan.changes.push((change, file.disk_name));
                }
            }
        }
    }

    /// A path whose local copy was unknown: first scan, a reset, or an un-ignored pattern.
    fn scan_unknown(
        &mut self,
        now: Duration,
        file: ScannedFile,
        resync: bool,
        plan: &mut ScanPlan,
        out: &mut Vec<Command>,
    ) {
        if let Some(unsent) = self.unsent.get(&file.path)
            && self.unchanged(unsent, &file)
        {
            if let Some(entry) = self.index.get_mut(&file.path)
                && entry.local == LocalState::NeedsScan
            {
                entry.local = LocalState::Present;
            }
            return;
        }
        self.fold_waiting(&file.path);
        let Some(entry) = self.index.get(&file.path).cloned() else {
            return;
        };
        let record = entry.record;
        let scanned = DiskState::of_scan(&file);
        // A local version the cluster had and a user replaced goes to trash when the
        // cluster's record takes the path; any other, such as a version nobody saw or a
        // conflict's loser whose copy may not exist yet, is kept as a conflict copy.
        let known = resync
            && file
                .content
                .is_some_and(|content| self.replaced_version(&file.path, content));
        let local = self.scanned_record(&file, VersionVector::new());
        let keep_old_as = (!known).then(|| conflict_copy_name(&local));
        if record.deleted && resync {
            // Decision 62: a file the cluster deleted is not sent back to the cluster.
            plan.resync_steps.push(Step {
                keep_old_as,
                expected: Some(scanned),
                ..Step::take(record)
            });
        } else if record.deleted {
            if let Some(entry) = self.index.get_mut(&file.path) {
                entry.local = LocalState::Present;
            }
            self.push_new(now, file, Some(&record), &mut plan.changes, out);
        } else if scanned.holds_content_of(&record) {
            // A merge stored while this device did not hold the path was never published
            // (decision 64): now that it holds the winner, it publishes it, so devices that
            // never got one of the merged records, as one a pruned tombstone replaced, converge.
            let unsigned_merge = record.sequence == 0;
            let commit = IndexEntry {
                record,
                local: LocalState::Present,
                disk_name: file.disk_name.clone(),
            };
            self.commit_with_metadata(&file, commit, None, unsigned_merge, out);
        } else if resync || !self.allowed(&self.me, &file.path, false) {
            // Decision 62, and a device that may not write: the cluster's version takes the
            // path.
            plan.resync_steps.push(Step {
                keep_old_as,
                expected: Some(scanned),
                ..Step::take(record)
            });
        } else {
            // First sync: a new local version concurrent with the cluster's, so the conflict
            // rules decide which keeps the path.
            self.push_new(now, file, None, &mut plan.changes, out);
            plan.cluster_records.push(record);
        }
    }

    /// Merges the records waiting at a path the index does not hold on disk into its record,
    /// as merging them would, so the scan judges the disk against the newest one.
    fn fold_waiting(&mut self, path: &NfcPath) {
        let Some(records) = self.waiting.remove(path) else {
            return;
        };
        for remote in records {
            let Some(current) = self.synced_record(path) else {
                return;
            };
            let resolution = self.resolve(current, &remote);
            if matches!(resolution, Resolution::Conflict { .. })
                && self.index.get(path).is_some_and(awaits_holding)
            {
                self.hold_unmerged(remote);
                continue;
            }
            if let Some(record) = resolution.record(remote)
                && let Some(entry) = self.index.get_mut(path)
            {
                entry.record = record;
            }
        }
    }

    /// Commits `entry`, whose content is on disk as `file`, first setting the disk's mtime and
    /// exec bit to the record's if they differ; directory mtimes are never set. `source` is
    /// the remote record behind `entry`, kept with the step so a restart merges it again.
    fn commit_with_metadata(
        &mut self,
        file: &ScannedFile,
        entry: IndexEntry,
        source: Option<FileRecord>,
        resolution: bool,
        out: &mut Vec<Command>,
    ) {
        let record = &entry.record;
        let differs = record.kind != Kind::Dir
            && (self.exec_differs(record, file.exec)
                || self.mtime_differs(record.mtime_ns, file.mtime_ns));
        if !differs {
            self.commit_step(entry, resolution);
            return;
        }
        let expected = DiskState::of_scan(file);
        out.push(Command::SetMetadata(MetadataPlan {
            path: file.path.clone(),
            expected: expected.clone(),
            mtime_ns: record.mtime_ns,
            exec: record.exec,
        }));
        let op = Op {
            expected,
            commit: Some(entry),
            source,
            fetch: None,
            writes: None,
            resolution,
        };
        self.ops.insert(file.path.clone(), op);
    }

    /// A step that completed before a restart, or a user who saved the bytes a waiting record
    /// brings: the disk holds what merging a waiting record with the index gives, so that
    /// merged record is committed, never the raw remote one, which may lack the index's
    /// changes.
    fn commit_waiting_match(&mut self, file: &ScannedFile, out: &mut Vec<Command>) -> bool {
        let scanned = DiskState::of_scan(file);
        let Some(waiting) = self.waiting.get(&file.path) else {
            return false;
        };
        let local = self.synced_record(&file.path);
        let found = waiting.iter().enumerate().find_map(|(index, remote)| {
            let (target, resolves) = match local {
                None => (remote.clone(), false),
                Some(local) => {
                    let resolution = self.resolve(local, remote);
                    let resolves = publishes(local, remote, &resolution);
                    // A remote loser still needs its copy, which only the merge plans.
                    if matches!(
                        resolution,
                        Resolution::Conflict {
                            loser: Side::Remote,
                            ..
                        }
                    ) {
                        return None;
                    }
                    (resolution.record(remote.clone())?, resolves)
                }
            };
            scanned
                .holds_content_of(&target)
                .then_some((index, target, resolves))
        });
        let Some((index, record, resolves)) = found else {
            return false;
        };
        let mut source = None;
        if let Some(waiting) = self.waiting.get_mut(&file.path) {
            source = Some(waiting.remove(index));
            if waiting.is_empty() {
                self.waiting.remove(&file.path);
            }
        }
        let entry = IndexEntry {
            record,
            local: LocalState::Present,
            disk_name: file.disk_name.clone(),
        };
        self.commit_with_metadata(file, entry, source, resolves, out);
        true
    }

    /// Same content and exec bit (where the filesystem has one), and an mtime within the
    /// tolerance (decision 53). Directory mtimes are not compared: they change whenever an
    /// entry below is added or removed, and the planner never sets them.
    fn unchanged(&self, record: &FileRecord, file: &ScannedFile) -> bool {
        DiskState::of_scan(file).holds_content_of(record)
            && !self.exec_differs(record, file.exec)
            && (record.kind == Kind::Dir || !self.mtime_differs(record.mtime_ns, file.mtime_ns))
    }

    /// Refused deletes stay local and are never counted; the others go to the delete guard.
    fn local_deletes(&mut self, now: Duration, deletes: Vec<NfcPath>, out: &mut Vec<Command>) {
        let mut allowed = Vec::new();
        for path in deletes {
            let Some(entry) = self.index.get(&path).cloned() else {
                continue;
            };
            if self.allowed(&self.me, &path, true) {
                allowed.push(path);
            } else if let Some(tombstone) = self.tombstone(now, &entry.record, out) {
                self.keep_unsent(tombstone, out);
            }
        }
        self.gather_local_deletes(now, allowed, out);
    }

    pub(super) fn scanned_record(&self, file: &ScannedFile, version: VersionVector) -> FileRecord {
        FileRecord {
            path: file.path.clone(),
            kind: file.kind,
            deleted: false,
            size: file.size,
            mtime_ns: file.mtime_ns,
            exec: file.exec,
            symlink_target: file.symlink_target.clone(),
            content: file.content,
            content_version: version.clone(),
            mode_version: version.clone(),
            version,
            modified_by: self.me_short(),
            sequence: 0,
        }
    }

    /// A record for a file with no live record here, after `base` (a tombstone) or from
    /// nothing.
    fn push_new(
        &self,
        now: Duration,
        file: ScannedFile,
        base: Option<&FileRecord>,
        changes: &mut Vec<Change>,
        out: &mut Vec<Command>,
    ) {
        let version = base.map(|base| base.version.clone()).unwrap_or_default();
        let Some(version) = self.bumped(now, &version, &file.path, out) else {
            return;
        };
        let mut record = self.scanned_record(&file, version);
        if let Some(base) = base.filter(|base| self.inherits_exec(base, &file)) {
            record.exec = base.exec;
            record.mode_version = base.mode_version.clone();
        }
        changes.push((record, file.disk_name));
    }

    /// The new record when the disk differs from `record`: a content change moves the content
    /// vector, an exec change the mode vector, and an mtime-only change neither (decision 53).
    fn local_change(
        &self,
        now: Duration,
        record: &FileRecord,
        file: &ScannedFile,
        out: &mut Vec<Command>,
    ) -> Option<FileRecord> {
        // A record never published, as a send-only device's file kept through an index reset,
        // holds content and a mode no other device saw: its first publication changes both.
        let unpublished = record.version == VersionVector::new();
        let content_changed = unpublished || !DiskState::of_scan(file).holds_content_of(record);
        let inherits_exec = self.inherits_exec(record, file);
        let mode_changed = unpublished || (record.exec != file.exec && !inherits_exec);
        let version = self.bumped(now, &record.version, &file.path, out)?;
        let mut changed = FileRecord {
            content_version: record.content_version.clone(),
            mode_version: record.mode_version.clone(),
            ..self.scanned_record(file, version.clone())
        };
        if inherits_exec {
            changed.exec = record.exec;
        }
        if content_changed {
            changed.content_version = version.clone();
        }
        if mode_changed {
            changed.mode_version = version;
        }
        Some(changed)
    }
}
