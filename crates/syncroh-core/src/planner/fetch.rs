// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fetches in flight: content arriving, and fetches dropped before their step touched the
//! disk, because a newer record or a user's change overtook them.

use super::{Command, DiskState, OldFile, Planner, ScanResult};
use crate::index::{FileRecord, Kind, VectorOrder};
use crate::paths::NfcPath;

impl Planner {
    /// The record a fetch in flight at `path` will write once its content arrives; the index
    /// keeps the previous record until then.
    pub fn fetching_record(&self, path: &NfcPath) -> Option<&FileRecord> {
        self.ops.get(path)?.fetch.as_ref().map(|plan| &plan.record)
    }

    /// An op that only fetches has not touched the disk, so a scan that finds the disk
    /// changed at its path records the user's change instead of skipping it: the fetch is
    /// dropped, and its source merges again after the scan, against the new local record.
    /// Returns the dropped contents, for [`Planner::cancel_unwanted`].
    pub(super) fn drop_fetches_overtaken(&mut self, scan: &ScanResult) -> Vec<[u8; 32]> {
        let overtaken: Vec<NfcPath> = self
            .ops
            .iter()
            .filter(|(path, op)| {
                let found = scan.found.iter().find(|file| &file.path == *path);
                op.fetch.is_some()
                    && scan.covers(path)
                    && match found {
                        Some(file) if file.kind == Kind::File && file.content.is_none() => false,
                        Some(file) => !self.same_disk(&DiskState::of_scan(file), &op.expected),
                        None => op.expected != DiskState::Absent,
                    }
            })
            .map(|(path, _)| path.clone())
            .collect();
        let mut cancelled = Vec::new();
        for path in overtaken {
            if let Some(source) = self.drop_fetch(&path, &mut cancelled) {
                self.waiting.entry(path).or_default().push(source);
            }
        }
        cancelled
    }

    /// Whether two disk states are the same entry, with mtimes within the tolerance.
    pub(super) fn same_disk(&self, a: &DiskState, b: &DiskState) -> bool {
        match (a, b) {
            (
                DiskState::File {
                    content,
                    size,
                    mtime_ns,
                    exec,
                },
                DiskState::File {
                    content: other_content,
                    size: other_size,
                    mtime_ns: other_mtime,
                    exec: other_exec,
                },
            ) => {
                content == other_content
                    && size == other_size
                    && exec == other_exec
                    && !self.mtime_differs(*mtime_ns, *other_mtime)
            }
            _ => a == b,
        }
    }

    /// Drops the op at `path` if it is still only fetching content for a remote record, so
    /// nothing has touched the disk; returns its source record. `cancelled` collects the
    /// content for [`Planner::cancel_unwanted`]. A conflict copy's fetch (no source) stays.
    pub(super) fn drop_fetch(
        &mut self,
        path: &NfcPath,
        cancelled: &mut Vec<[u8; 32]>,
    ) -> Option<FileRecord> {
        let only_fetching = self
            .ops
            .get(path)
            .is_some_and(|op| op.fetch.is_some() && op.source.is_some());
        if !only_fetching {
            return None;
        }
        let op = self.ops.remove(path)?;
        cancelled.extend(op.writes);
        op.source
    }

    /// A record for a path whose op only fetches, and that supersedes the op's source, drops
    /// the fetch and merges against the index instead, so a fetch that never finishes (its
    /// content gone everywhere) cannot hold back newer records. A concurrent record still
    /// waits for the step, since merging it first would fetch both contents, and so does any
    /// record for a step that keeps the local version as a conflict copy: the newer record
    /// may be a resolution published by a device that could not fetch that version, and
    /// taking it would trash the only copy.
    pub(super) fn supersede_fetch(&mut self, remote: &FileRecord, cancelled: &mut Vec<[u8; 32]>) {
        let superseded = self.ops.get(&remote.path).is_some_and(|op| {
            let keeps_local = op
                .fetch
                .as_ref()
                .is_some_and(|plan| matches!(plan.old, OldFile::ConflictCopy(_)));
            !keeps_local
                && op.source.as_ref().is_some_and(|source| {
                    source.version.compare(&remote.version) == VectorOrder::Lesser
                })
        });
        if superseded {
            self.drop_fetch(&remote.path, cancelled);
        }
    }

    /// Tells the driver to stop fetching each content in `cancelled` that no op fetches or
    /// writes from `.syncroh/tmp` any more.
    pub(super) fn cancel_unwanted(&self, cancelled: Vec<[u8; 32]>, out: &mut Vec<Command>) {
        for content in cancelled {
            let wanted = self.ops.values().any(|op| op.writes == Some(content));
            let command = Command::CancelFetch { content };
            if !wanted && !out.contains(&command) {
                out.push(command);
            }
        }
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
}
