// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tree conflicts: one device turned a directory into a file (or deleted it) while another
//! added or edited an entry below it. A directory beats a file, as in a conflict on one path,
//! and an edit beats a delete, so the directory stays; a file that wanted its place is kept as
//! a conflict copy, and this device publishes the directory as a resolution (decision 64).

use std::collections::BTreeSet;
use std::time::Duration;

use super::apply::{Below, Step, children};
use super::{Command, Planner, is_under};
use crate::conflict::conflict_copy_name;
use crate::guard::DeleteSource;
use crate::index::{FileRecord, Kind, LocalState, VersionVector};
use crate::paths::NfcPath;

/// The directory every resolver of a tree conflict publishes, so concurrent
/// resolutions have the same payload and merge without another one.
fn directory(record: &FileRecord, other: Option<&FileRecord>) -> FileRecord {
    let merge = |pick: fn(&FileRecord) -> &VersionVector| {
        other.map_or_else(
            || pick(record).clone(),
            |other| pick(record).merge(pick(other)),
        )
    };
    FileRecord {
        kind: Kind::Dir,
        deleted: false,
        size: 0,
        mtime_ns: 0,
        exec: false,
        symlink_target: None,
        content: None,
        version: merge(|record| &record.version),
        content_version: merge(|record| &record.content_version),
        mode_version: merge(|record| &record.mode_version),
        sequence: 0,
        ..record.clone()
    }
}

impl Planner {
    /// Settles tree conflicts after a full scan: a step that would replace or remove a
    /// directory with live entries below it, and a file on disk whose path holds live records
    /// below it. A conflict is settled only once a pull that some peer answered completed
    /// after a scan first saw it, so the records that would end it (such as the deletes below
    /// a directory the cluster removed) had time to arrive.
    pub(super) fn settle_tree_conflicts(&mut self, now: Duration, out: &mut Vec<Command>) {
        let mut steps = Vec::new();
        let blocked: Vec<NfcPath> = self
            .blocked
            .iter()
            .filter(|(path, step)| {
                self.free_tree(path)
                    && self.settled_below(path)
                    && self.still_current(step)
                    && matches!(self.below(step), Below::Live)
            })
            .map(|(path, _)| path.clone())
            .collect();
        let paths: BTreeSet<&NfcPath> = self.index.keys().chain(self.unsent.keys()).collect();
        let files: Vec<(FileRecord, Option<FileRecord>)> = paths
            .into_iter()
            .filter(|path| self.free_tree(path) && self.has_live_records_below(path))
            .filter_map(|path| {
                let file = self.on_disk_record(path)?;
                let synced = self.synced_record(path);
                (file.kind != Kind::Dir).then(|| (file.clone(), synced.cloned()))
            })
            .collect();
        let seen: BTreeSet<NfcPath> = blocked
            .iter()
            .cloned()
            .chain(files.iter().map(|(file, _)| file.path.clone()))
            .collect();
        self.tree_conflicts.retain(|path, _| seen.contains(path));
        let pulls = self.pulls_completed;
        let mut ripe = BTreeSet::new();
        for path in seen {
            if *self.tree_conflicts.entry(path.clone()).or_insert(pulls) < pulls {
                ripe.insert(path);
            }
        }
        for path in blocked.into_iter().filter(|path| ripe.contains(path)) {
            let Some(step) = self.blocked.remove(&path) else {
                continue;
            };
            let current = self.synced_record(&path);
            let target = directory(&step.target, current);
            let remote_copy = (!step.target.deleted).then(|| FileRecord {
                path: conflict_copy_name(&step.target),
                ..step.target.clone()
            });
            steps.push(Step {
                remote_copy,
                resolution: true,
                ..Step::take(target)
            });
        }
        // A file on disk, synced or refused, where the records want a directory.
        let files = files
            .into_iter()
            .filter(|(file, _)| ripe.contains(&file.path));
        for (file, synced) in files {
            // A refused file loses to the cluster's directory once its record is here, as any
            // refused change does (decision 47); a synced one loses to the records below it.
            let refused = self.unsent.contains_key(&file.path);
            let target = match synced {
                Some(synced) if synced.kind == Kind::Dir && !synced.deleted => synced,
                _ if refused => continue,
                _ => directory(&file, None),
            };
            steps.push(Step {
                keep_old_as: Some(conflict_copy_name(&file)),
                resolution: !refused,
                ..Step::take(target)
            });
        }
        self.run_steps(now, steps, Some(DeleteSource::Incoming), out);
    }

    /// Nothing is in flight at or below `path`, and no record waits at it.
    fn free_tree(&self, path: &NfcPath) -> bool {
        !self.ops.contains_key(path)
            && children(&self.ops, path).next().is_none()
            && !self.waiting.contains_key(path)
    }

    /// No step or record waits below `path`, such as deletes the guard holds or gathers, that
    /// could still empty it.
    fn settled_below(&self, path: &NfcPath) -> bool {
        children(&self.held, path).next().is_none()
            && !self
                .guard
                .gathered()
                .any(|gathered| gathered != path && is_under(gathered, path))
            && children(&self.blocked, path).next().is_none()
            && children(&self.waiting, path).next().is_none()
    }

    /// A live record below `path` that this device would hold on disk: in the index, or
    /// waiting or failed because `path` is not a directory.
    fn has_live_records_below(&self, path: &NfcPath) -> bool {
        let in_index = children(&self.index, path).any(|child| {
            let entry = &self.index[child];
            !entry.record.deleted
                && matches!(entry.local, LocalState::Present | LocalState::NeedsScan)
        });
        let live = |records: &[FileRecord]| records.iter().any(|record| !record.deleted);
        in_index
            || children(&self.failed, path).any(|child| live(&self.failed[child].records))
            || children(&self.waiting, path).any(|child| live(&self.waiting[child]))
    }
}
