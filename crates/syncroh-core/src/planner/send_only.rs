// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Send-only folders (M2 decisions 19 to 21): the device keeps its own version.
//!
//! Incoming records are neither applied to the disk nor merged into the index. Each is held
//! here as out of sync, the newest per path. The device's own records keep the vectors of
//! what it holds, so a later local edit is concurrent with every remote version it did not
//! apply, and other devices keep the edit and that version side by side as a conflict. Merging
//! the remote vectors into its record would make the edit look newer than versions this device
//! never applied, and peers would replace them without a copy. Vectors merge only where
//! nothing can be lost: a record whose content, kind and exec bit this device already holds is
//! adopted, and [`Event::Override`](super::Event::Override) is the user's decision to
//! supersede everything held back.
//!
//! After an index reset the device pulls without applying (decision 21): a file the cluster
//! has in another version is indexed with an empty version, which no record ever includes,
//! and is not published until an override.

use std::time::Duration;

use super::apply::{Held, Step};
use super::retry::newest;
use super::{Command, DiskState, Phase, Planner, ScanResult, ScanScope, ScannedFile};
use crate::conflict::{Resolution, merge_mode};
use crate::guard::DeleteSource;
use crate::index::{FileRecord, IndexEntry, Kind, LocalState, VectorOrder, VersionVector};
use crate::paths::{NfcPath, unrepresentable};

impl Planner {
    /// Paths where this send-only device holds back incoming records, ignored paths left out.
    pub fn out_of_sync(&self) -> impl Iterator<Item = &NfcPath> {
        self.out_of_sync
            .iter()
            .filter(|(path, records)| !self.ignored_at(path, records))
            .map(|(path, _)| path)
    }

    /// The held records, for the saved state.
    pub(super) fn out_of_sync_records(&self) -> impl Iterator<Item = &FileRecord> {
        self.out_of_sync.values().flatten()
    }

    fn ignored_at(&self, path: &NfcPath, records: &[FileRecord]) -> bool {
        records
            .first()
            .is_some_and(|record| self.config.is_ignored.matches(path, record.kind))
    }

    /// Leaving send-only hands the held records back to merge as waiting ones. A file never
    /// published since an index reset gets the reset's rules instead (decision 62): the
    /// cluster's version takes the path and the file becomes a conflict copy. Joining holds
    /// back what waits to merge and the records of files this device never had, which would
    /// otherwise be pulled; what is on disk stays.
    pub(super) fn send_only_changed(&mut self, was_send_only: bool, out: &mut Vec<Command>) {
        if was_send_only && !self.send_only {
            let mut rescan = Vec::new();
            for (path, records) in std::mem::take(&mut self.out_of_sync) {
                let mut records = newest(records);
                let unpublished = self.index.get(&path).is_some_and(|entry| {
                    entry.local == LocalState::Present
                        && entry.record.version == VersionVector::new()
                });
                if unpublished
                    && !records.is_empty()
                    && let Some(entry) = self.index.get_mut(&path)
                {
                    entry.record = records.remove(0);
                    entry.local = LocalState::NeedsScan;
                    self.resync_paths.insert(path.clone());
                    rescan.push(path.clone());
                }
                self.waiting.entry(path).or_default().extend(records);
            }
            self.waiting.retain(|_, records| !records.is_empty());
            if self.phase == Phase::Running && !rescan.is_empty() {
                out.push(Command::Rescan(ScanScope::Paths(rescan)));
            }
        } else if !was_send_only && self.send_only {
            let unheld: Vec<NfcPath> = self
                .index
                .iter()
                .filter(|(_, entry)| entry.local == LocalState::NeedsScan && !entry.record.deleted)
                .map(|(path, _)| path.clone())
                .collect();
            for path in unheld {
                if let Some(entry) = self.index.remove(&path) {
                    self.hold_back(entry.record);
                }
            }
            self.hold_waiting();
        }
    }

    /// Holds back every record waiting to merge.
    pub(super) fn hold_waiting(&mut self) {
        for record in std::mem::take(&mut self.waiting).into_values().flatten() {
            self.hold_back(record);
        }
    }

    /// Holds `remote` back, unless the index already includes it or this device holds its
    /// content and adopts it.
    pub(super) fn hold_back(&mut self, remote: FileRecord) {
        let included = self.index.get(&remote.path).is_some_and(|entry| {
            entry.local == LocalState::Present
                && matches!(
                    remote.version.compare(&entry.record.version),
                    VectorOrder::Lesser | VectorOrder::Equal
                )
        });
        if included || self.adopt(&remote) {
            return;
        }
        let held = self.out_of_sync.entry(remote.path.clone()).or_default();
        held.push(remote);
        *held = newest(std::mem::take(held));
    }

    /// Adopts `remote` when the disk holds its content, kind and exec bit, or its delete: the
    /// index takes the merged vectors and keeps the disk's mtime. Nothing is published: the
    /// devices that apply records publish the resolutions (decision 64), and two send-only
    /// devices that each published their own mtime would answer each other forever.
    fn adopt(&mut self, remote: &FileRecord) -> bool {
        let path = &remote.path;
        if self.phase != Phase::Running
            || !self.settled(path)
            || self.held.contains_key(path)
            || self.unsent.contains_key(path)
        {
            return false;
        }
        let entry = self.index.get(path).cloned();
        if entry
            .as_ref()
            .is_some_and(|entry| entry.local != LocalState::Present)
        {
            return false;
        }
        let on_disk = self.on_disk_record(path).cloned();
        let same = match &on_disk {
            None => remote.deleted && !self.has_present_children(path),
            Some(own) => {
                DiskState::of_record(own).holds_content_of(remote)
                    && !self.exec_differs(remote, own.exec)
            }
        };
        if !same {
            return false;
        }
        let record = match &entry {
            None => remote.clone(),
            Some(entry) => match self.resolve(&entry.record, remote) {
                Resolution::InSync | Resolution::KeepLocal => return true,
                Resolution::TakeRemote => remote.clone(),
                Resolution::Merged(merged) => merged,
                Resolution::Conflict { .. } => return false,
            },
        };
        let mtime_ns = on_disk.map(|own| own.mtime_ns);
        let disk_name = entry.and_then(|entry| entry.disk_name);
        self.store_adopted(record, mtime_ns, disk_name);
        true
    }

    /// Stores an adopted record as the disk's, with the disk's mtime when it differs.
    fn store_adopted(
        &mut self,
        mut record: FileRecord,
        disk_mtime_ns: Option<i64>,
        disk_name: Option<Vec<u8>>,
    ) {
        if let Some(mtime_ns) = disk_mtime_ns
            && record.kind == Kind::File
            && self.mtime_differs(record.mtime_ns, mtime_ns)
        {
            record.mtime_ns = mtime_ns;
        }
        self.commit(IndexEntry {
            record,
            local: LocalState::Present,
            disk_name,
        });
    }

    /// Drops held records the index record at `path` includes, once it describes the disk.
    pub(super) fn prune_out_of_sync(&mut self, path: &NfcPath) {
        let Some(entry) = self.index.get(path) else {
            return;
        };
        if entry.local != LocalState::Present {
            return;
        }
        let current = entry.record.version.clone();
        if let Some(held) = self.out_of_sync.get_mut(path) {
            held.retain(|record| {
                !matches!(
                    record.version.compare(&current),
                    VectorOrder::Lesser | VectorOrder::Equal
                )
            });
            if held.is_empty() {
                self.out_of_sync.remove(path);
            }
        }
    }

    /// After a scan, held records at the paths it covered are tried again, since the disk may
    /// now hold their content.
    pub(super) fn recheck_out_of_sync(&mut self, scan: &ScanResult) {
        let paths: Vec<NfcPath> = self
            .out_of_sync
            .keys()
            .filter(|path| scan.covers(path))
            .cloned()
            .collect();
        for path in paths {
            for record in self.out_of_sync.remove(&path).unwrap_or_default() {
                self.hold_back(record);
            }
        }
    }

    /// A scanned file with no index record at a path where records are held back. One with
    /// the content of a held record adopts it. Otherwise, after an index reset the file is
    /// indexed with an empty version, unpublished until an override (decision 21), and
    /// returns `None`; any other time it is a new local file, returned to publish.
    pub(super) fn scanned_beside_held(
        &mut self,
        file: ScannedFile,
        resync: bool,
    ) -> Option<ScannedFile> {
        let disk = DiskState::of_scan(&file);
        let matching = self.out_of_sync.get(&file.path).and_then(|held| {
            held.iter()
                .find(|record| {
                    disk.holds_content_of(record) && !self.exec_differs(record, file.exec)
                })
                .cloned()
        });
        if let Some(record) = matching {
            self.store_adopted(record, Some(file.mtime_ns), file.disk_name);
            return None;
        }
        if !resync {
            return Some(file);
        }
        let record = self.scanned_record(&file, VersionVector::new());
        self.index.insert(
            file.path.clone(),
            IndexEntry {
                record,
                local: LocalState::Present,
                disk_name: file.disk_name,
            },
        );
        None
    }

    /// On a send-only device, a step that would apply a record the index does not hold is
    /// dropped and its record held back. Pulls of the index's own records still run, as when
    /// the user rejects a held local delete.
    pub(super) fn hold_back_remote_steps(&mut self, steps: Vec<Step>) -> Vec<Step> {
        let mut kept = Vec::new();
        for step in steps {
            if self.synced_record(&step.source.path) == Some(&step.source) {
                kept.push(step);
            } else {
                self.hold_back(step.source);
            }
        }
        kept
    }

    /// [`Event::Override`](super::Event::Override). Paths with a step in flight or a held or
    /// gathered delete, ignored paths and names this device cannot hold stay out of sync. A
    /// delete where nothing is live elsewhere deletes nothing, so the guard does not count it,
    /// but it waits while the guard holds deletes.
    pub(super) fn override_out_of_sync(&mut self, now: Duration, out: &mut Vec<Command>) {
        let paths: Vec<NfcPath> = self
            .out_of_sync
            .iter()
            .filter(|(path, records)| {
                self.settled(path)
                    && !self.held.contains_key(*path)
                    && !self.ignored_at(path, records)
            })
            .map(|(path, _)| path.clone())
            .collect();
        let mut changes = Vec::new();
        let mut deletes = Vec::new();
        let mut settled_deletes = Vec::new();
        let on_disk: Vec<NfcPath> = self
            .index
            .keys()
            .filter(|path| self.on_disk(path))
            .cloned()
            .collect();
        for path in paths {
            if let Some(own) = self.on_disk_record(&path).cloned() {
                let merged = self.known_version(&path, &own.version);
                let Some(version) = self.bumped(now, &merged, &path, out) else {
                    continue;
                };
                let disk_name = self
                    .index
                    .get(&path)
                    .and_then(|entry| entry.disk_name.clone());
                let (exec, mode_version) = self
                    .known_mode(&path, &own)
                    .unwrap_or_else(|| (own.exec, version.clone()));
                let record = FileRecord {
                    content_version: version.clone(),
                    exec,
                    mode_version,
                    version,
                    modified_by: self.me_short(),
                    sequence: 0,
                    ..own
                };
                changes.push((record, disk_name));
            } else if self.has_present_children(&path) || !self.could_hold(&on_disk, &path) {
                // A directory with entries here speaks through them; a name this device
                // cannot hold is not one its user removed.
            } else if self.live_elsewhere(&path) {
                deletes.push((path, Held::LocalDelete));
            } else {
                settled_deletes.push(path);
            }
        }
        for (path, _) in self.hold_if_tripped(now, DeleteSource::Local, deletes, out) {
            settled_deletes.push(path);
        }
        if self.guard.paused_by().is_none() {
            for path in settled_deletes {
                changes.extend(self.override_tombstone(now, &path, out).map(|t| (t, None)));
            }
        }
        self.commit_local(changes, out);
    }

    /// Whether a file could exist at `path` next to the names on disk (decision 18), and no
    /// record held back there is of a kind this device cannot hold.
    fn could_hold(&self, on_disk: &[NfcPath], path: &NfcPath) -> bool {
        let invalid = self
            .index
            .get(path)
            .is_some_and(|entry| matches!(entry.local, LocalState::Invalid(_)));
        let mut held = self.out_of_sync.get(path).into_iter().flatten();
        let refused = held.any(|record| self.refused_kind(record).is_some());
        let mut names = on_disk.to_vec();
        names.push(path.clone());
        !invalid && !refused && !unrepresentable(&names, self.config.target).contains_key(path)
    }

    /// Whether some record held back at `path`, or the index record of a file never here,
    /// is live.
    fn live_elsewhere(&self, path: &NfcPath) -> bool {
        let held = self.out_of_sync.get(path).into_iter().flatten();
        let indexed = self
            .index
            .get(path)
            .filter(|entry| entry.local != LocalState::Present)
            .map(|entry| &entry.record);
        held.chain(indexed).any(|record| !record.deleted)
    }

    /// `base` merged with the index record and every held record at `path`.
    fn known_version(&self, path: &NfcPath, base: &VersionVector) -> VersionVector {
        let held = self.out_of_sync.get(path).into_iter().flatten();
        let indexed = self.index.get(path).map(|entry| &entry.record);
        held.chain(indexed).fold(base.clone(), |version, record| {
            version.merge(&record.version)
        })
    }

    /// The exec bit and mode vector of `own`, a file on disk, merged with the index record's
    /// and every held record's at `path`: an override cannot decide a bit its filesystem does
    /// not store. `None` where it does.
    fn known_mode(&self, path: &NfcPath, own: &FileRecord) -> Option<(bool, VersionVector)> {
        if !self.config.target.no_exec_bit || own.kind != Kind::File {
            return None;
        }
        let held = self.out_of_sync.get(path).into_iter().flatten();
        let indexed = self.index.get(path).map(|entry| &entry.record);
        let known = held
            .chain(indexed)
            .filter(|record| record.kind == Kind::File);
        let own = (own.exec, own.mode_version.clone());
        Some(known.fold(own, |(exec, mode), record| {
            merge_mode((exec, &mode), (record.exec, &record.mode_version))
        }))
    }

    /// A tombstone over every version known at `path`, for an override of a file this device
    /// does not have; `None` when nothing is held there.
    pub(super) fn override_tombstone(
        &self,
        now: Duration,
        path: &NfcPath,
        out: &mut Vec<Command>,
    ) -> Option<FileRecord> {
        let held = self.out_of_sync.get(path)?;
        let template = held
            .iter()
            .find(|record| !record.deleted)
            .or(held.first())?;
        let version = self.known_version(path, &template.version);
        self.tombstone(
            now,
            &FileRecord {
                version,
                ..template.clone()
            },
            out,
        )
    }
}
