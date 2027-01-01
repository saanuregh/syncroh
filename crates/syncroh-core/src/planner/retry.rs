// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Steps finishing, failing and being retried: waiting records, blocked steps, parked
//! failures and held deletes.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{
    Command, DiskState, Failed, Held, Op, Planner, ScanResult, ScanScope, StatusEvent, is_under,
};
use crate::guard::DeleteSource;
use crate::index::{FileRecord, LocalState, VectorOrder};
use crate::paths::NfcPath;

/// Drops every record another one in the list supersedes, keeping the first of equal ones, in
/// order. A superseded record's author's successor already saw it, so merging it adds nothing.
pub(super) fn newest(records: Vec<FileRecord>) -> Vec<FileRecord> {
    let superseded = |index: usize, record: &FileRecord| {
        records.iter().enumerate().any(|(other_index, other)| {
            match record.version.compare(&other.version) {
                VectorOrder::Lesser => true,
                VectorOrder::Equal => other_index < index,
                VectorOrder::Greater | VectorOrder::Concurrent => false,
            }
        })
    };
    let keep: Vec<bool> = records
        .iter()
        .enumerate()
        .map(|(index, record)| !superseded(index, record))
        .collect();
    records
        .into_iter()
        .zip(keep)
        .filter_map(|(record, keep)| keep.then_some(record))
        .collect()
}

impl Planner {
    /// Paths whose step failed with the disk unchanged, until a retry works or the path changes.
    pub fn stuck(&self) -> impl Iterator<Item = &NfcPath> {
        self.stuck
            .iter()
            .filter(|path| self.failed.contains_key(path) || self.ops.contains_key(path))
    }

    pub(super) fn on_applied(&mut self, path: &NfcPath) {
        self.note_step_finished(path);
        let fetching = self.ops.get(path).is_some_and(|op| op.fetch.is_some());
        if fetching {
            return;
        }
        let Some(op) = self.ops.remove(path) else {
            return;
        };
        if let Some(entry) = op.commit {
            let frees = entry.frees_name();
            self.commit_step(entry, op.resolution);
            // Once after many deletes: looking for free names reads the whole index.
            self.names_freed |= frees && !self.ops.values().any(Op::frees_name);
        }
        self.copy_done(path);
        self.stuck.remove(path);
        // A step above or below may have failed only because this one had not run yet.
        let related: Vec<NfcPath> = self
            .failed
            .keys()
            .filter(|failed| is_under(failed, path) || is_under(path, failed))
            .cloned()
            .collect();
        for failed in related {
            self.retry_failed(&failed);
        }
    }

    pub(super) fn on_apply_failed(&mut self, path: NfcPath, out: &mut Vec<Command>) {
        self.note_step_finished(&path);
        let Some(op) = self.ops.remove(&path) else {
            return;
        };
        if op.commit.is_none() {
            // A conflict copy whose content no device holds any more.
            self.copy_done(&path);
            out.push(Command::Report(StatusEvent::ApplyStuck { path }));
            return;
        }
        let had_source = op.source.is_some();
        let mut records: Vec<FileRecord> = op.source.into_iter().collect();
        records.extend(self.waiting.remove(&path).unwrap_or_default());
        let failed = Failed {
            expected: op.expected,
            records,
            had_source,
        };
        self.failed.insert(path.clone(), failed);
        out.push(Command::Rescan(ScanScope::Paths(vec![path])));
    }

    /// Hands a failed path's records back to merge again.
    fn retry_failed(&mut self, path: &NfcPath) {
        if let Some(failed) = self.failed.remove(path) {
            self.waiting
                .entry(path.clone())
                .or_default()
                .extend(failed.records);
        }
    }

    /// Decides the failed paths in the scan's scope. A path whose disk changed, that a full
    /// scan covers, or whose failed step a newer record supersedes is retried after this
    /// scan's local changes. The others are parked and reported once; the returned set.
    pub(super) fn check_failed(
        &mut self,
        scan: &ScanResult,
        out: &mut Vec<Command>,
    ) -> BTreeSet<NfcPath> {
        let mut parked = BTreeSet::new();
        let in_scope: Vec<NfcPath> = self
            .failed
            .keys()
            .filter(|path| scan.covers(path))
            .cloned()
            .collect();
        for path in in_scope {
            let now_on_disk = scan
                .found
                .iter()
                .find(|file| file.path == path)
                .map_or(DiskState::Absent, DiskState::of_scan);
            // Storage checks a step's expected mtime within the tolerance, so a coarse
            // filesystem's rounded mtime is the same disk state.
            let unchanged = self
                .failed
                .get(&path)
                .is_some_and(|failed| self.same_disk(&now_on_disk, &failed.expected));
            let Some(failed) = self.failed.get_mut(&path) else {
                continue;
            };
            // Records merge one after another, so the retry plans a different step only when
            // a newer record replaces the one that failed, or the failed step had none.
            let records = std::mem::take(&mut failed.records);
            let kept = newest(records.clone());
            let untried = if failed.had_source {
                kept.first() != records.first()
            } else {
                !kept.is_empty()
            };
            failed.records = kept;
            if unchanged && !untried && scan.scope != ScanScope::Full {
                if self.stuck.insert(path.clone()) {
                    out.push(Command::Report(StatusEvent::ApplyStuck {
                        path: path.clone(),
                    }));
                }
                parked.insert(path);
            } else {
                self.retry_failed(&path);
            }
        }
        parked
    }

    /// Nothing is in flight at or above `path`.
    fn free(&self, path: &NfcPath) -> bool {
        !self.ops.contains_key(path) && !self.ancestor_busy(path)
    }

    /// Merges waiting records whose path has nothing in flight at or above it, newest first,
    /// then retries blocked steps. A record for a path whose step waits (blocked or held)
    /// meets that step in `merge_remote`, which replaces it when the record supersedes it.
    pub(super) fn retry_waiting(&mut self, now: Duration, out: &mut Vec<Command>) {
        self.release_unmerged();
        let paths: Vec<NfcPath> = self
            .waiting
            .keys()
            .filter(|path| self.free(path))
            .cloned()
            .collect();
        for path in paths {
            if let Some(records) = self.waiting.remove(&path) {
                self.merge_remote(now, newest(records), out);
            }
        }
        let paths: Vec<NfcPath> = self
            .blocked
            .keys()
            .filter(|path| self.free(path))
            .cloned()
            .collect();
        let mut steps = Vec::new();
        for path in paths {
            let Some(step) = self.blocked.remove(&path) else {
                continue;
            };
            if self.still_current(&step) {
                steps.push(step);
            } else {
                self.waiting.entry(path).or_default().push(step.source);
            }
        }
        self.run_steps(now, steps, Some(DeleteSource::Incoming), out);
        let ready: Vec<NfcPath> = self
            .deferred_scans
            .iter()
            .filter(|path| !self.ancestor_busy(path))
            .cloned()
            .collect();
        if !ready.is_empty() {
            for path in &ready {
                self.deferred_scans.remove(path);
            }
            out.push(Command::Rescan(ScanScope::Paths(ready)));
        }
    }

    /// The guard's resume skips the check, so the held deletes go ahead without tripping it
    /// again.
    pub(super) fn on_guard_confirmed(&mut self, now: Duration, out: &mut Vec<Command>) {
        if self.guard.paused_by().is_none() {
            return;
        }
        self.guard.resume();
        let mut changes = Vec::new();
        let mut steps = Vec::new();
        for (path, held) in std::mem::take(&mut self.held) {
            match held {
                Held::Remote(step) if self.still_current(&step) => steps.push(*step),
                Held::Remote(step) => self.waiting.entry(path).or_default().push(step.source),
                Held::LocalDelete => {
                    let own = self.index.get(&path).cloned().filter(|entry| {
                        entry.local == LocalState::Present && !entry.record.deleted
                    });
                    // Not a file deleted here: an override's delete of a file never here.
                    let tombstone = match own {
                        Some(entry) => self
                            .tombstone(now, &entry.record, out)
                            .map(|tombstone| (tombstone, entry.disk_name)),
                        None => self
                            .override_tombstone(now, &path, out)
                            .map(|tombstone| (tombstone, None)),
                    };
                    changes.extend(tombstone);
                }
            }
        }
        self.commit_local(changes, out);
        self.run_steps(now, steps, None, out);
    }

    /// Undoes the held deletes. A file deleted here is marked as awaiting a scan, so the
    /// rescan pulls it back from peers instead of sending its delete. A file a peer deleted
    /// stays, and this device publishes it again over the delete, so peers fetch it back; one
    /// this device no longer holds takes the delete, and one it may not write stays unsent.
    pub(super) fn on_guard_rejected(&mut self, now: Duration, out: &mut Vec<Command>) {
        if self.guard.paused_by().is_none() {
            return;
        }
        self.guard.resume();
        let mut pulls = Vec::new();
        let mut republished = Vec::new();
        for (path, held) in std::mem::take(&mut self.held) {
            let Some(entry) = self.index.get(&path).cloned() else {
                continue;
            };
            if entry.record.deleted {
                continue;
            }
            match held {
                Held::LocalDelete => {
                    if let Some(entry) = self.index.get_mut(&path) {
                        entry.local = LocalState::NeedsScan;
                    }
                    pulls.push(path);
                }
                Held::Remote(step) if entry.local == LocalState::Present => {
                    let merged = entry.record.version.merge(&step.target.version);
                    let Some(version) = self.bumped(now, &merged, &path, out) else {
                        continue;
                    };
                    // A device that may not write the path (receive-only, say) cannot send
                    // the file back: it takes the delete into its index, as its peers have,
                    // and keeps the file as an unsent local change (decision 47).
                    if !self.allowed(&self.me, &path, false) {
                        self.store(step.target.clone(), entry.local, entry.disk_name.clone());
                    }
                    let record = FileRecord {
                        version,
                        sequence: 0,
                        ..entry.record
                    };
                    republished.push((record, entry.disk_name));
                }
                // Nothing here to send back (ignored now, or not scanned since): the delete is
                // recorded without touching the disk, so this device agrees with its peers. A
                // file a later scan finds is published again as a newer edit.
                Held::Remote(step) => self.store(step.target, entry.local, entry.disk_name),
            }
        }
        if !pulls.is_empty() {
            out.push(Command::Rescan(ScanScope::Paths(pulls)));
        }
        self.commit_local(republished, out);
    }
}
