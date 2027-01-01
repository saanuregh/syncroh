// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Turning decided records into disk steps, one per path, and starting them.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ops::Bound;
use std::time::Duration;

use super::{
    BlockRequest, Command, DiskState, MetadataPlan, OldFile, Planner, ReplacePlan, StatusEvent,
    TrashPlan, is_under,
};
use crate::conflict::{Resolution, Side, conflict_copy_name};
use crate::guard::DeleteSource;
use crate::index::{FileRecord, IndexEntry, Kind, LocalState};
use crate::paths::NfcPath;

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
    /// The fetched content the step writes from `.syncroh/tmp`, until it completes.
    pub(super) writes: Option<[u8; 32]>,
    /// The committed record is a merge of concurrent records, published once stored.
    pub(super) resolution: bool,
}

impl Op {
    /// Whether this step takes an entry away without putting another in its place.
    pub(super) fn deletes(&self) -> bool {
        self.commit
            .as_ref()
            .is_some_and(|entry| entry.record.deleted)
    }
}

/// A failed step's records, parked until a rescan shows the disk changed, a new record for the
/// path arrives, a step above or below it completes, or a full scan retries it.
pub(super) struct Failed {
    pub(super) expected: DiskState,
    pub(super) records: Vec<FileRecord>,
    /// The failed step came from `records[0]`.
    pub(super) had_source: bool,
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
    /// `target` merges concurrent records; it is published once committed (decision 64).
    pub(super) resolution: bool,
    /// The index record when the step started waiting (blocked or held). If the index has
    /// changed by the time it may run, as when a scan recorded a local edit, the step is stale
    /// and its source is merged again instead.
    pub(super) planned_on: Option<FileRecord>,
}

impl Step {
    pub(super) fn take(target: FileRecord) -> Step {
        Step {
            source: target.clone(),
            target,
            keep_old_as: None,
            remote_copy: None,
            expected: None,
            resolution: false,
            planned_on: None,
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
            resolution: false,
            planned_on: None,
        })
    }
}

/// What lies below a directory that a step would replace or remove.
pub(super) enum Below {
    Nothing,
    /// Only this device's refused changes, which the cluster never saw.
    UnsentOnly,
    /// Synced entries, or steps in flight.
    Live,
}

/// The keys strictly below directory `path`, in order.
pub(super) fn children<'a, V>(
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
    pub(super) fn ancestor_busy(&self, path: &NfcPath) -> bool {
        self.ops
            .keys()
            .any(|busy| busy != path && is_under(path, busy))
    }

    pub(super) fn step_disk(&self, step: &Step) -> DiskState {
        step.expected
            .clone()
            .unwrap_or_else(|| self.disk_state(&step.target.path))
    }

    /// Runs steps through the name check, the directory check and, for `guard_source`, the
    /// delete guard, then applies them: parents before children, deepest deletes first, and
    /// nothing below a path whose step is in flight.
    pub(super) fn run_steps(
        &mut self,
        now: Duration,
        mut steps: Vec<Step>,
        guard_source: Option<DeleteSource>,
        out: &mut Vec<Command>,
    ) {
        if self.send_only {
            steps = self.hold_back_remote_steps(steps);
        }
        for step in &mut steps {
            self.protect_unsent(step);
        }
        let mut steps = self.check_names(steps, out);
        self.skip_existing_copies(&mut steps);
        let mut ready = Vec::new();
        let mut deletes = Vec::new();
        for mut step in steps {
            let path = step.target.path.clone();
            if self.ops.contains_key(&path) {
                self.waiting.entry(path).or_default().push(step.source);
                continue;
            }
            if self.ancestor_busy(&path) || self.blocked.contains_key(&path) {
                self.block(step);
                continue;
            }
            match self.below(&step) {
                Below::Live => {
                    self.block(step);
                    continue;
                }
                Below::UnsentOnly
                    if step.target.deleted || self.refused_kind(&step.target).is_some() =>
                {
                    self.keep_refused_directory(step, out);
                    continue;
                }
                Below::UnsentOnly => {
                    // Storage moves the directory aside whole, refused entries and all.
                    let local = self
                        .on_disk_record(&path)
                        .cloned()
                        .unwrap_or_else(|| FileRecord {
                            kind: Kind::Dir,
                            size: 0,
                            content: None,
                            symlink_target: None,
                            ..step.target.clone()
                        });
                    step.keep_old_as = Some(conflict_copy_name(&local));
                }
                Below::Nothing => {}
            }
            if step.target.deleted && self.step_disk(&step) != DiskState::Absent {
                step.planned_on = self.index_record(&path);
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
        ready.sort_by_key(|step| step.target.path.components().count());
        deletes.sort_by_key(|step| Reverse(step.target.path.components().count()));
        for step in ready.into_iter().chain(deletes) {
            if self.ancestor_busy(&step.target.path) {
                self.block(step);
            } else {
                self.apply_step(step, out);
            }
        }
    }

    /// Parks a step until the tree around it settles; a path keeps its first blocked step,
    /// and a later one's record waits to merge after it.
    fn block(&mut self, mut step: Step) {
        let path = step.target.path.clone();
        step.planned_on = self.index_record(&path);
        match self.blocked.entry(path) {
            Entry::Vacant(slot) => {
                slot.insert(step);
            }
            Entry::Occupied(slot) => {
                let path = slot.key().clone();
                self.waiting.entry(path).or_default().push(step.source);
            }
        }
    }

    pub(super) fn index_record(&self, path: &NfcPath) -> Option<FileRecord> {
        self.index.get(path).map(|entry| entry.record.clone())
    }

    /// Whether a waiting step was planned against the index record still in place.
    pub(super) fn still_current(&self, step: &Step) -> bool {
        let current = self.synced_record(&step.target.path);
        current == step.planned_on.as_ref()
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

    /// The record that is or will be at `path`: a live entry on disk, a step in flight, or a
    /// step in `steps`.
    fn occupant<'a>(&'a self, path: &NfcPath, steps: &'a [Step]) -> Option<&'a FileRecord> {
        let planned = steps
            .iter()
            .map(|step| &step.target)
            .find(|target| &target.path == path && !target.deleted);
        let in_flight = self.ops.get(path).and_then(|op| {
            op.commit
                .as_ref()
                .map(|entry| &entry.record)
                .or(op.fetch.as_ref().map(|plan| &plan.record))
        });
        planned.or(in_flight).or(self.on_disk_record(path))
    }

    /// A conflict copy that already exists, or that another step creates, is not made again:
    /// a local loser whose copy holds the same content goes to trash instead, and a remote
    /// loser's copy is skipped. A different occupant keeps the copy, which storage then
    /// refuses rather than overwrite.
    fn skip_existing_copies(&self, steps: &mut [Step]) {
        for index in 0..steps.len() {
            let path = steps[index].target.path.clone();
            if let Some(copy) = steps[index].keep_old_as.clone()
                && let (Some(occupant), Some(loser)) =
                    (self.occupant(&copy, steps), self.on_disk_record(&path))
                && occupant.same_content(loser)
            {
                steps[index].keep_old_as = None;
            }
            if let Some(copy) = steps[index]
                .remote_copy
                .as_ref()
                .map(|copy| copy.path.clone())
                && self.occupant(&copy, steps).is_some()
            {
                steps[index].remote_copy = None;
            }
        }
    }

    /// What is below the directory the step would replace or remove, if it does either.
    pub(super) fn below(&self, step: &Step) -> Below {
        let target = &step.target;
        let stays_dir = !target.deleted && target.kind == Kind::Dir;
        if stays_dir || self.step_disk(step) != DiskState::Dir {
            return Below::Nothing;
        }
        let path = &target.path;
        let synced = |child: &NfcPath| !self.unsent.contains_key(child) && self.on_disk(child);
        if children(&self.index, path).any(synced) || children(&self.ops, path).next().is_some() {
            Below::Live
        } else if children(&self.unsent, path).any(|child| !self.unsent[child].deleted) {
            Below::UnsentOnly
        } else {
            Below::Nothing
        }
    }

    /// The cluster deleted a directory that holds only this device's refused entries, or
    /// replaced it with one this device cannot hold: the index takes that record and the
    /// directory stays on disk as a refused local version.
    fn keep_refused_directory(&mut self, step: Step, out: &mut Vec<Command>) {
        let path = step.target.path.clone();
        let local = self.on_disk_record(&path).cloned();
        let disk_name = self
            .index
            .get(&path)
            .and_then(|entry| entry.disk_name.clone());
        let state = self.state_once_applied(&step.target, out);
        self.commit(IndexEntry {
            record: step.target,
            local: state,
            disk_name,
        });
        let local = local.unwrap_or(FileRecord {
            kind: Kind::Dir,
            deleted: false,
            symlink_target: None,
            ..step.source
        });
        self.keep_unsent(local, out);
    }

    /// How the index holds `record` once its step ran: present, or refused (and reported) when
    /// the filesystem has no entries of its kind, so the step only takes away what it replaces.
    fn state_once_applied(&self, record: &FileRecord, out: &mut Vec<Command>) -> LocalState {
        match self.refused_kind(record) {
            None => LocalState::Present,
            Some(reason) => {
                let path = record.path.clone();
                out.push(Command::Report(StatusEvent::NameSkipped { path, reason }));
                LocalState::Invalid(reason)
            }
        }
    }

    fn apply_step(&mut self, step: Step, out: &mut Vec<Command>) {
        let path = step.target.path.clone();
        let expected = self.step_disk(&step);
        let believed = self.on_disk_record(&path).cloned();
        if self.keeps_local_delete(&step) {
            // The index takes the merge unpublished; the pending delete then covers it.
            let disk_name = self
                .index
                .get(&path)
                .and_then(|entry| entry.disk_name.clone());
            self.commit(IndexEntry {
                record: step.target,
                local: LocalState::Present,
                disk_name,
            });
            return;
        }
        // The remote record wins over a delete the guard is holding or gathering.
        let local_deleted = self.local_delete_pending(&path);
        self.release_local_delete(&path);
        if let Some(copy) = step.remote_copy {
            self.start_remote_copy(&path, copy, out);
        }
        let disk_name = self
            .index
            .get(&path)
            .and_then(|entry| entry.disk_name.clone());
        let target = step.target;
        // A local loser its user deleted cannot be kept as a copy here, so this device does not
        // publish the merge as a resolution: devices that still hold the loser resolve the
        // conflict themselves and keep it (decision 64).
        let resolution = step.resolution && !(local_deleted && step.keep_old_as.is_some());
        let local = if expected.holds_content_of(&target) {
            LocalState::Present
        } else {
            self.state_once_applied(&target, out)
        };
        let entry = IndexEntry {
            record: target.clone(),
            local,
            disk_name,
        };
        let start = |planner: &mut Planner, entry: IndexEntry| {
            let op = Op {
                expected: expected.clone(),
                commit: Some(entry),
                source: Some(step.source.clone()),
                fetch: None,
                writes: None,
                resolution,
            };
            planner.ops.insert(path.clone(), op);
        };
        if target.deleted || local != LocalState::Present {
            if expected == DiskState::Absent {
                self.commit_step(entry, resolution);
            } else {
                let old = step
                    .keep_old_as
                    .clone()
                    .map_or(OldFile::Trash, OldFile::ConflictCopy);
                out.push(Command::MoveToTrash(TrashPlan {
                    path: path.clone(),
                    expected: expected.clone(),
                    old,
                }));
                start(self, entry);
            }
        } else if expected.holds_content_of(&target) {
            let metadata_differs = target.kind != Kind::Dir
                && believed.as_ref().is_some_and(|disk| {
                    self.exec_differs(&target, disk.exec)
                        || self.mtime_differs(disk.mtime_ns, target.mtime_ns)
                });
            if metadata_differs {
                out.push(Command::SetMetadata(MetadataPlan {
                    path: path.clone(),
                    expected: expected.clone(),
                    mtime_ns: target.mtime_ns,
                    exec: target.exec,
                }));
                start(self, entry);
            } else {
                self.commit_step(entry, resolution);
            }
        } else {
            let old = step
                .keep_old_as
                .map_or(OldFile::Trash, OldFile::ConflictCopy);
            let plan = ReplacePlan {
                record: target,
                expected: expected.clone(),
                old,
            };
            self.fetch_or_replace(plan, Some(entry), Some(step.source), resolution, out);
        }
    }

    /// Stores a completed step's record, queueing it for publication if it is a resolution:
    /// now, or once its remote loser's copy is here.
    pub(super) fn commit_step(&mut self, entry: IndexEntry, resolution: bool) {
        if resolution {
            self.queue_resolution(entry.clone());
        }
        self.commit(entry);
    }

    pub(super) fn fetch_or_replace(
        &mut self,
        plan: ReplacePlan,
        commit: Option<IndexEntry>,
        source: Option<FileRecord>,
        resolution: bool,
        out: &mut Vec<Command>,
    ) {
        let path = plan.record.path.clone();
        let mut op = Op {
            expected: plan.expected.clone(),
            commit,
            source,
            fetch: None,
            writes: None,
            resolution,
        };
        if plan.record.kind != Kind::File {
            out.push(Command::Replace(plan));
            self.ops.insert(path, op);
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
        op.fetch = Some(plan);
        op.writes = Some(content);
        self.ops.insert(path, op);
    }
}
