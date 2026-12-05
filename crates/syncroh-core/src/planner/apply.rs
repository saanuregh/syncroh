// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Turning decided records into disk steps, one per path, and tracking them until they
//! complete.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::ops::Bound;
use std::time::Duration;

use super::{
    BlockRequest, Command, DiskState, MetadataPlan, OldFile, PauseReason, Planner, ReplacePlan,
    ScanScope, StatusEvent, Target, TrashPlan, is_under,
};
use crate::conflict::{Resolution, Side, conflict_copy_name};
use crate::guard::{DeleteSource, GuardDecision};
use crate::index::{FileRecord, IndexEntry, Kind, LocalState};
use crate::paths::{NfcPath, unrepresentable};

/// A delete the guard holds until the user confirms.
pub(super) enum Held {
    /// A file gone from disk whose tombstone is not yet recorded or sent.
    LocalDelete,
    Remote(Box<Step>),
}

/// A disk step in flight.
pub(super) struct Op {
    pub(super) expected: DiskState,
    /// Stored when the step completes; `None` for a conflict copy, which the next scan records.
    pub(super) commit: Option<IndexEntry>,
    /// The remote record the step came from, merged again if the step fails.
    pub(super) source: Option<FileRecord>,
    /// The replace to issue once the blocks arrive.
    pub(super) fetch: Option<ReplacePlan>,
}

/// A failed step's records, parked until a rescan shows the disk changed or a new record for
/// the path arrives.
pub(super) struct Failed {
    pub(super) expected: DiskState,
    pub(super) records: Vec<FileRecord>,
    pub(super) reported: bool,
}

/// A disk change decided for one path.
pub(super) struct Step {
    pub(super) target: FileRecord,
    pub(super) keep_old_as: Option<NfcPath>,
    /// The remote loser of a conflict, renamed to its copy name.
    pub(super) remote_copy: Option<FileRecord>,
    /// The disk state when the planner's belief does not cover it, as for a path the first
    /// scan after a reset found.
    pub(super) expected: Option<DiskState>,
    pub(super) source: FileRecord,
}

impl Step {
    pub(super) fn take(target: FileRecord) -> Step {
        Step {
            source: target.clone(),
            target,
            keep_old_as: None,
            remote_copy: None,
            expected: None,
        }
    }

    pub(super) fn from_resolution(resolution: Resolution, remote: FileRecord) -> Option<Step> {
        let (target, keep_old_as, remote_copy) = match resolution {
            Resolution::InSync | Resolution::KeepLocal => return None,
            Resolution::TakeRemote => (remote.clone(), None, None),
            Resolution::Merged(target) => (target, None, None),
            Resolution::Conflict {
                winner,
                loser: Side::Local,
                copy_name,
            } => (winner, Some(copy_name), None),
            Resolution::Conflict {
                winner,
                loser: Side::Remote,
                copy_name,
            } => {
                let copy = FileRecord {
                    path: copy_name,
                    ..remote.clone()
                };
                (winner, None, Some(copy))
            }
        };
        Some(Step {
            target,
            keep_old_as,
            remote_copy,
            expected: None,
            source: remote,
        })
    }
}

/// The keys strictly below directory `path`, in order.
fn children<'a, V>(
    map: &'a BTreeMap<NfcPath, V>,
    path: &'a NfcPath,
) -> impl Iterator<Item = &'a NfcPath> {
    let end = format!("{path}0");
    map.range::<NfcPath, _>((Bound::Excluded(path), Bound::Unbounded))
        .map(|(child, _)| child)
        .take_while(move |child| child.as_str() <= end.as_str())
        .filter(move |child| is_under(child, path))
}

impl Planner {
    /// Drops a delete the guard holds for a file gone from disk; a held remote step stays.
    pub(super) fn release_local_delete(&mut self, path: &NfcPath) {
        if matches!(self.held.get(path), Some(Held::LocalDelete)) {
            self.held.remove(path);
        }
    }

    fn step_disk(&self, step: &Step) -> DiskState {
        step.expected
            .clone()
            .unwrap_or_else(|| self.disk_state(&step.target.path))
    }

    /// Runs steps through the name check, the directory check and, for `guard_source`, the
    /// delete guard, then applies them, deepest deletes first.
    pub(super) fn run_steps(
        &mut self,
        now: Duration,
        mut steps: Vec<Step>,
        guard_source: Option<DeleteSource>,
        out: &mut Vec<Command>,
    ) {
        for step in &mut steps {
            self.protect_unsent(step);
        }
        let mut ready = Vec::new();
        let mut deletes = Vec::new();
        for step in self.check_names(steps, out) {
            let path = step.target.path.clone();
            if self.ops.contains_key(&path) {
                self.waiting.entry(path).or_default().push(step.source);
            } else if self.removes_full_dir(&step) {
                self.blocked.insert(path, step);
            } else if step.target.deleted && self.step_disk(&step) != DiskState::Absent {
                deletes.push((path, Held::Remote(Box::new(step))));
            } else {
                ready.push(step);
            }
        }
        if let Some(source) = guard_source {
            deletes = self.hold_if_tripped(now, source, deletes, out);
        }
        let mut deletes: Vec<Step> = deletes
            .into_iter()
            .filter_map(|(_, held)| match held {
                Held::Remote(step) => Some(*step),
                Held::LocalDelete => None,
            })
            .collect();
        deletes.sort_by_key(|step| Reverse(step.target.path.components().count()));
        for step in ready.into_iter().chain(deletes) {
            self.apply_step(step, out);
        }
    }

    /// A refused local version that a remote change replaces is kept as a conflict copy.
    fn protect_unsent(&self, step: &mut Step) {
        if let Some(unsent) = self.unsent.get(&step.target.path)
            && !unsent.deleted
            && !step.target.deleted
            && !unsent.same_content(&step.target)
        {
            step.keep_old_as = Some(conflict_copy_name(unsent));
        }
    }

    /// Holds `deletes` when the guard trips, and returns the ones that may go ahead.
    pub(super) fn hold_if_tripped(
        &mut self,
        now: Duration,
        source: DeleteSource,
        deletes: Vec<(NfcPath, Held)>,
        out: &mut Vec<Command>,
    ) -> Vec<(NfcPath, Held)> {
        if deletes.is_empty() {
            return deletes;
        }
        let was_paused = self.guard.paused_by().is_some();
        let count = u64::try_from(deletes.len()).unwrap_or(u64::MAX);
        let live = self.live_files();
        if self.guard.check(now, source, count, live) == GuardDecision::Allow {
            return deletes;
        }
        if !was_paused {
            out.push(Command::PauseFolder(PauseReason::DeleteGuard(source)));
        }
        self.held.extend(deletes);
        Vec::new()
    }

    /// Whether the step would replace or remove a directory that has live entries below it.
    fn removes_full_dir(&self, step: &Step) -> bool {
        let target = &step.target;
        let stays_dir = !target.deleted && target.kind == Kind::Dir;
        if stays_dir || self.step_disk(step) != DiskState::Dir {
            return false;
        }
        let path = &target.path;
        children(&self.index, path).any(|child| self.on_disk(child))
            || children(&self.ops, path).next().is_some()
    }

    /// Drops steps that would create a name this device cannot hold (decision 18). A conflict
    /// copy name that cannot exist falls back to the trash for a local loser and is skipped for
    /// a remote one, whose content stays on its device.
    fn check_names(&mut self, steps: Vec<Step>, out: &mut Vec<Command>) -> Vec<Step> {
        if self.config.target == Target::default() {
            return steps;
        }
        let creates_target = |planner: &Planner, step: &Step| {
            !step.target.deleted && planner.step_disk(step) == DiskState::Absent
        };
        let mut candidates = Vec::new();
        for step in &steps {
            if creates_target(self, step) {
                candidates.push(step.target.path.clone());
            }
            candidates.extend(step.keep_old_as.clone());
            candidates.extend(step.remote_copy.as_ref().map(|copy| copy.path.clone()));
        }
        if candidates.is_empty() {
            return steps;
        }
        let mut names: Vec<NfcPath> = self
            .index
            .keys()
            .filter(|path| self.on_disk(path))
            .cloned()
            .collect();
        names.extend(candidates);
        let invalid = unrepresentable(&names, self.config.target);
        let report = |path: &NfcPath, out: &mut Vec<Command>| {
            invalid.get(path).map(|&reason| {
                out.push(Command::Report(StatusEvent::NameSkipped {
                    path: path.clone(),
                    reason,
                }));
                reason
            })
        };
        let mut kept = Vec::new();
        for mut step in steps {
            if step
                .keep_old_as
                .as_ref()
                .is_some_and(|copy| report(copy, out).is_some())
            {
                step.keep_old_as = None;
            }
            if step
                .remote_copy
                .as_ref()
                .is_some_and(|copy| report(&copy.path, out).is_some())
            {
                step.remote_copy = None;
            }
            if creates_target(self, &step)
                && let Some(reason) = report(&step.target.path, out)
            {
                self.store(step.target, LocalState::Invalid(reason), None);
                continue;
            }
            kept.push(step);
        }
        kept
    }

    fn apply_step(&mut self, step: Step, out: &mut Vec<Command>) {
        let path = step.target.path.clone();
        let expected = self.step_disk(&step);
        let believed = self.on_disk_record(&path).cloned();
        // The remote record wins over a delete the guard is holding.
        self.release_local_delete(&path);
        if let Some(copy) = step.remote_copy
            && !self.ops.contains_key(&copy.path)
        {
            let plan = ReplacePlan {
                record: copy,
                expected: DiskState::Absent,
                old: OldFile::Trash,
            };
            self.fetch_or_replace(plan, None, None, out);
        }
        let disk_name = self
            .index
            .get(&path)
            .and_then(|entry| entry.disk_name.clone());
        let target = step.target;
        let entry = IndexEntry {
            record: target.clone(),
            local: LocalState::Present,
            disk_name,
        };
        if target.deleted {
            if expected == DiskState::Absent {
                self.commit(entry);
            } else {
                let plan = TrashPlan {
                    path: path.clone(),
                    expected: expected.clone(),
                };
                out.push(Command::MoveToTrash(plan));
                self.start(path, expected, Some(entry), Some(step.source), None);
            }
        } else if expected.holds_content_of(&target) {
            let metadata_differs = target.kind != Kind::Dir
                && believed.as_ref().is_some_and(|disk| {
                    disk.exec != target.exec || self.mtime_differs(disk.mtime_ns, target.mtime_ns)
                });
            if metadata_differs {
                out.push(Command::SetMetadata(MetadataPlan {
                    path: path.clone(),
                    expected: expected.clone(),
                    mtime_ns: target.mtime_ns,
                    exec: target.exec,
                }));
                self.start(path, expected, Some(entry), Some(step.source), None);
            } else {
                self.commit(entry);
            }
        } else {
            let old = step
                .keep_old_as
                .map_or(OldFile::Trash, OldFile::ConflictCopy);
            let plan = ReplacePlan {
                record: target,
                expected,
                old,
            };
            self.fetch_or_replace(plan, Some(entry), Some(step.source), out);
        }
    }

    pub(super) fn start(
        &mut self,
        path: NfcPath,
        expected: DiskState,
        commit: Option<IndexEntry>,
        source: Option<FileRecord>,
        fetch: Option<ReplacePlan>,
    ) {
        let op = Op {
            expected,
            commit,
            source,
            fetch,
        };
        self.ops.insert(path, op);
    }

    fn fetch_or_replace(
        &mut self,
        plan: ReplacePlan,
        commit: Option<IndexEntry>,
        source: Option<FileRecord>,
        out: &mut Vec<Command>,
    ) {
        let path = plan.record.path.clone();
        let expected = plan.expected.clone();
        if plan.record.kind != Kind::File {
            out.push(Command::Replace(plan));
            self.start(path, expected, commit, source, None);
            return;
        }
        let Some(content) = plan.record.content else {
            out.push(Command::Report(StatusEvent::UnfetchableRecord { path }));
            return;
        };
        out.push(Command::RequestBlocks(BlockRequest {
            path: path.clone(),
            content,
            size: plan.record.size,
        }));
        self.start(path, expected, commit, source, Some(plan));
    }

    pub(super) fn on_blocks_ready(&mut self, content: [u8; 32], out: &mut Vec<Command>) {
        for op in self.ops.values_mut() {
            if op
                .fetch
                .as_ref()
                .is_some_and(|plan| plan.record.content == Some(content))
                && let Some(plan) = op.fetch.take()
            {
                out.push(Command::Replace(plan));
            }
        }
    }

    pub(super) fn on_applied(&mut self, path: &NfcPath) {
        let fetching = self.ops.get(path).is_some_and(|op| op.fetch.is_some());
        if !fetching
            && let Some(op) = self.ops.remove(path)
            && let Some(entry) = op.commit
        {
            self.commit(entry);
        }
    }

    pub(super) fn on_apply_failed(&mut self, path: NfcPath, out: &mut Vec<Command>) {
        let Some(op) = self.ops.remove(&path) else {
            return;
        };
        if op.commit.is_none() {
            // A conflict copy; its content stays on the device that sent it.
            out.push(Command::Report(StatusEvent::ApplyStuck { path }));
            return;
        }
        let mut records: Vec<FileRecord> = op.source.into_iter().collect();
        records.extend(self.waiting.remove(&path).unwrap_or_default());
        let failed = Failed {
            expected: op.expected,
            records,
            reported: false,
        };
        self.failed.insert(path.clone(), failed);
        out.push(Command::Rescan(ScanScope::Paths(vec![path])));
    }

    /// Merges records whose step completed and retries blocked directory steps.
    pub(super) fn retry_waiting(&mut self, now: Duration, out: &mut Vec<Command>) {
        let free = |planner: &Planner, path: &NfcPath| !planner.ops.contains_key(path);
        let paths: Vec<NfcPath> = self
            .waiting
            .keys()
            .filter(|path| free(self, path))
            .cloned()
            .collect();
        for path in paths {
            if let Some(records) = self.waiting.remove(&path) {
                self.merge_remote(now, records, true, out);
            }
        }
        let paths: Vec<NfcPath> = self
            .blocked
            .keys()
            .filter(|path| free(self, path))
            .cloned()
            .collect();
        let steps = paths
            .iter()
            .filter_map(|path| self.blocked.remove(path))
            .collect();
        self.run_steps(now, steps, Some(DeleteSource::Incoming), out);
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
                Held::Remote(step) => steps.push(*step),
                Held::LocalDelete => {
                    let Some(entry) = self.index.get(&path).cloned() else {
                        continue;
                    };
                    if entry.local == LocalState::Present
                        && !entry.record.deleted
                        && let Some(tombstone) = self.tombstone(now, &entry.record, out)
                    {
                        changes.push((tombstone, entry.disk_name));
                    }
                }
            }
        }
        self.commit_local(changes, out);
        self.run_steps(now, steps, None, out);
    }
}
