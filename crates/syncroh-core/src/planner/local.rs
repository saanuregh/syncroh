// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local path: turn scan results into this device's signed records.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{
    Command, DiskState, Held, MetadataPlan, Phase, Planner, ScanResult, ScanScope, ScannedFile,
    StatusEvent, Step,
};
use crate::conflict::conflict_copy_name;
use crate::guard::DeleteSource;
use crate::index::{
    DeviceShort, FileRecord, IndexEntry, Kind, LocalState, MAX_BATCH_RECORDS, MissingAction,
    SignedBatch, VersionVector,
};
use crate::paths::NfcPath;

type Change = (FileRecord, Option<Vec<u8>>);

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
    pub(super) fn on_scan(&mut self, now: Duration, scan: ScanResult, out: &mut Vec<Command>) {
        let resync = match self.phase {
            Phase::Pulling | Phase::Stopped => return,
            Phase::AwaitingScan { .. } if scan.scope != ScanScope::Full => return,
            Phase::AwaitingScan { resync } => resync,
            Phase::Running => false,
        };
        self.phase = Phase::Running;
        let parked = self.check_failed(&scan, out);
        let mut plan = ScanPlan::default();
        let mut seen = BTreeSet::new();
        for file in scan.found {
            seen.insert(file.path.clone());
            let unhashed = file.kind == Kind::File && file.content.is_none();
            if unhashed
                || parked.contains(&file.path)
                || self.config.is_ignored.matches(&file.path)
                || self.ops.contains_key(&file.path)
            {
                continue;
            }
            self.release_local_delete(&file.path);
            match self.index.get(&file.path).map(|entry| entry.local) {
                Some(LocalState::Invalid(_) | LocalState::NotStored | LocalState::Ignored) => {}
                Some(LocalState::NeedsScan) => self.scan_unknown(now, file, resync, &mut plan, out),
                Some(LocalState::Present) | None => self.scan_known(now, file, &mut plan, out),
            }
        }

        let mut deletes = Vec::new();
        let mut pulls = Vec::new();
        for (path, entry) in &self.index {
            let skip = seen.contains(path)
                || parked.contains(path)
                || !scan.scope.covers(path)
                || self.ops.contains_key(path);
            if skip {
                continue;
            }
            match entry.missing_on_disk() {
                MissingAction::Tombstone if self.on_disk(path) => deletes.push(path.clone()),
                MissingAction::Pull => pulls.push(Step::take(entry.record.clone())),
                MissingAction::Tombstone | MissingAction::Leave => {}
            }
        }
        // A refused version of a path the cluster no longer has is simply gone.
        let gone: Vec<NfcPath> = self
            .unsent
            .iter()
            .filter(|(path, record)| {
                !record.deleted
                    && !seen.contains(*path)
                    && scan.scope.covers(path)
                    && !deletes.contains(path)
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in gone {
            self.unsent.remove(&path);
        }

        self.local_deletes(now, deletes, &mut plan.changes, out);
        self.commit_local(plan.changes, out);
        self.run_steps(now, pulls, None, out);
        self.run_steps(now, plan.resync_steps, Some(DeleteSource::Incoming), out);
        self.merge_remote(now, plan.cluster_records, true, out);
    }

    /// Parks the failed paths in scope whose disk did not change, reporting each once; the
    /// others get their records back to merge after this scan's local changes.
    fn check_failed(&mut self, scan: &ScanResult, out: &mut Vec<Command>) -> BTreeSet<NfcPath> {
        let mut parked = BTreeSet::new();
        let in_scope: Vec<NfcPath> = self
            .failed
            .keys()
            .filter(|path| scan.scope.covers(path))
            .cloned()
            .collect();
        for path in in_scope {
            let now_on_disk = scan
                .found
                .iter()
                .find(|file| file.path == path)
                .map_or(DiskState::Absent, DiskState::of_scan);
            let Some(failed) = self.failed.get_mut(&path) else {
                continue;
            };
            if now_on_disk == failed.expected {
                if !failed.reported {
                    failed.reported = true;
                    out.push(Command::Report(StatusEvent::ApplyStuck {
                        path: path.clone(),
                    }));
                }
                parked.insert(path);
            } else if let Some(failed) = self.failed.remove(&path) {
                self.waiting.entry(path).or_default().extend(failed.records);
            }
        }
        parked
    }

    /// A path that is present here, or new.
    fn scan_known(
        &mut self,
        now: Duration,
        file: ScannedFile,
        plan: &mut ScanPlan,
        out: &mut Vec<Command>,
    ) {
        if let Some(disk) = self.on_disk_record(&file.path)
            && self.unchanged(disk, &file)
        {
            return;
        }
        // A step that completed before a restart: the disk already holds a waiting record.
        if let Some(record) = self.take_waiting_match(&file) {
            let entry = IndexEntry {
                record,
                local: LocalState::Present,
                disk_name: file.disk_name,
            };
            self.commit(entry);
            return;
        }
        let record = self.index.get(&file.path).map(|entry| entry.record.clone());
        match record {
            None => self.push_new(now, file, None, &mut plan.changes, out),
            Some(record) if record.deleted => {
                self.push_new(now, file, Some(&record.version), &mut plan.changes, out);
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
        let Some(entry) = self.index.get(&file.path).cloned() else {
            return;
        };
        let record = entry.record;
        let scanned = DiskState::of_scan(&file);
        if record.deleted && resync {
            // Decision 62: a file the cluster deleted goes to trash, not back to the cluster.
            plan.resync_steps.push(Step {
                expected: Some(scanned),
                ..Step::take(record)
            });
        } else if record.deleted {
            self.push_new(now, file, Some(&record.version), &mut plan.changes, out);
        } else if scanned.holds_content_of(&record) {
            let commit = IndexEntry {
                record: record.clone(),
                local: LocalState::Present,
                disk_name: file.disk_name,
            };
            if record.kind != Kind::Dir
                && (record.exec != file.exec || self.mtime_differs(record.mtime_ns, file.mtime_ns))
            {
                out.push(Command::SetMetadata(MetadataPlan {
                    path: file.path.clone(),
                    expected: scanned.clone(),
                    mtime_ns: record.mtime_ns,
                    exec: record.exec,
                }));
                self.start(file.path, scanned, Some(commit), None, None);
            } else {
                self.commit(commit);
            }
        } else if resync || !self.allowed(&self.me, &file.path, false) {
            // Decision 62, and a device that may not write: the cluster's version takes the
            // path and the local file becomes the conflict copy.
            let local = self.scanned_record(&file, VersionVector::new());
            plan.resync_steps.push(Step {
                keep_old_as: Some(conflict_copy_name(&local)),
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

    fn take_waiting_match(&mut self, file: &ScannedFile) -> Option<FileRecord> {
        let scanned = DiskState::of_scan(file);
        let waiting = self.waiting.get_mut(&file.path)?;
        let index = waiting
            .iter()
            .position(|record| scanned.holds_content_of(record))?;
        let record = waiting.remove(index);
        if waiting.is_empty() {
            self.waiting.remove(&file.path);
        }
        Some(record)
    }

    /// Same content and exec bit, and an mtime within the tolerance (decision 53).
    fn unchanged(&self, record: &FileRecord, file: &ScannedFile) -> bool {
        DiskState::of_scan(file).holds_content_of(record)
            && record.exec == file.exec
            && !self.mtime_differs(record.mtime_ns, file.mtime_ns)
    }

    /// Refused deletes stay local and are never counted; the guard may hold the others.
    fn local_deletes(
        &mut self,
        now: Duration,
        deletes: Vec<NfcPath>,
        changes: &mut Vec<Change>,
        out: &mut Vec<Command>,
    ) {
        let mut allowed = Vec::new();
        for path in deletes {
            let Some(entry) = self.index.get(&path).cloned() else {
                continue;
            };
            if self.allowed(&self.me, &path, true) {
                allowed.push((path, Held::LocalDelete));
            } else if let Some(tombstone) = self.tombstone(now, &entry.record, out) {
                self.keep_unsent(tombstone, out);
            }
        }
        for (path, _) in self.hold_if_tripped(now, DeleteSource::Local, allowed, out) {
            let Some(entry) = self.index.get(&path).cloned() else {
                continue;
            };
            if let Some(tombstone) = self.tombstone(now, &entry.record, out) {
                changes.push((tombstone, entry.disk_name));
            }
        }
    }

    fn keep_unsent(&mut self, record: FileRecord, out: &mut Vec<Command>) {
        let path = record.path.clone();
        if self.unsent.insert(path.clone(), record).is_none() {
            out.push(Command::Report(StatusEvent::LocalChangeNotAllowed { path }));
        }
    }

    /// Signs this device's own records, then stores them. Changes the policy refuses stay
    /// local and unsent; if signing fails nothing is stored, so the next scan tries again
    /// without leaving a gap in the sequence.
    pub(super) fn commit_local(&mut self, changes: Vec<Change>, out: &mut Vec<Command>) {
        let mut send = Vec::new();
        for (mut record, disk_name) in changes {
            if !self.allowed(&self.me, &record.path, record.deleted) {
                self.keep_unsent(record, out);
                continue;
            }
            let Some(next) = self.next_seq.checked_add(send.len() as u64) else {
                out.push(Command::Report(StatusEvent::SigningFailed {
                    message: "sequence numbers exhausted".to_owned(),
                }));
                return;
            };
            record.sequence = next;
            send.push((record, disk_name));
        }
        let records: Vec<FileRecord> = send.iter().map(|(record, _)| record.clone()).collect();
        let mut batches = Vec::new();
        for chunk in records.chunks(MAX_BATCH_RECORDS) {
            let signed = SignedBatch::sign(
                &self.key,
                &self.config.cluster_root,
                self.config.folder.clone(),
                self.config.epoch,
                chunk[0].sequence,
                chunk.to_vec(),
            );
            match signed {
                Ok(batch) => batches.push(batch),
                Err(error) => {
                    out.push(Command::Report(StatusEvent::SigningFailed {
                        message: error.to_string(),
                    }));
                    return;
                }
            }
        }
        let Some(last) = records.last() else {
            return;
        };
        let Some(next_seq) = last.sequence.checked_add(1) else {
            out.push(Command::Report(StatusEvent::SigningFailed {
                message: "sequence numbers exhausted".to_owned(),
            }));
            return;
        };
        self.next_seq = next_seq;
        for (record, disk_name) in send {
            self.commit(IndexEntry {
                record,
                local: LocalState::Present,
                disk_name,
            });
        }
        out.extend(batches.into_iter().map(Command::SendBatch));
    }

    fn me_short(&self) -> DeviceShort {
        DeviceShort::of(&self.me)
    }

    /// Bumps `vector` with this device's counter, reporting an overflow for `path`.
    fn bumped(
        &self,
        now: Duration,
        vector: &VersionVector,
        path: &NfcPath,
        out: &mut Vec<Command>,
    ) -> Option<VersionVector> {
        let mut vector = vector.clone();
        match vector.bump(self.me_short(), now.as_secs()) {
            Ok(()) => Some(vector),
            Err(_) => {
                out.push(Command::Report(StatusEvent::CounterOverflow {
                    path: path.clone(),
                }));
                None
            }
        }
    }

    fn scanned_record(&self, file: &ScannedFile, version: VersionVector) -> FileRecord {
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

    /// A record for a file with no live record here, after `base` (a tombstone's vector) or
    /// from nothing.
    fn push_new(
        &self,
        now: Duration,
        file: ScannedFile,
        base: Option<&VersionVector>,
        changes: &mut Vec<Change>,
        out: &mut Vec<Command>,
    ) {
        let empty = VersionVector::new();
        let Some(version) = self.bumped(now, base.unwrap_or(&empty), &file.path, out) else {
            return;
        };
        let record = self.scanned_record(&file, version);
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
        let content_changed = !DiskState::of_scan(file).holds_content_of(record);
        let mode_changed = record.exec != file.exec;
        let version = self.bumped(now, &record.version, &file.path, out)?;
        let mut changed = FileRecord {
            content_version: record.content_version.clone(),
            mode_version: record.mode_version.clone(),
            ..self.scanned_record(file, version.clone())
        };
        if content_changed {
            changed.content_version = version.clone();
        }
        if mode_changed {
            changed.mode_version = version;
        }
        Some(changed)
    }

    pub(super) fn tombstone(
        &self,
        now: Duration,
        record: &FileRecord,
        out: &mut Vec<Command>,
    ) -> Option<FileRecord> {
        let version = self.bumped(now, &record.version, &record.path, out)?;
        let mtime_ns = i64::try_from(now.as_nanos()).unwrap_or(i64::MAX);
        Some(FileRecord {
            deleted: true,
            size: 0,
            mtime_ns,
            symlink_target: None,
            content: None,
            content_version: version.clone(),
            version,
            modified_by: self.me_short(),
            ..record.clone()
        })
    }
}
