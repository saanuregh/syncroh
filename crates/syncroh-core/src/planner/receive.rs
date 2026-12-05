// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The receive path: merge admitted remote records into the index and plan their steps.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{Command, Held, Phase, Planner, Step};
use crate::conflict::{self, Resolution, same_payload};
use crate::guard::DeleteSource;
use crate::ignore::{IncomingRoute, route_incoming};
use crate::index::{FileRecord, LocalState};
use crate::paths::NfcPath;

/// Whether merging `remote` into `local` is a resolution this device publishes (decision 64):
/// concurrent records whose payloads differ. Same-payload records, such as two devices'
/// resolutions of one conflict, merge the same way in any order, so they need none.
pub(super) fn publishes(local: &FileRecord, remote: &FileRecord, resolution: &Resolution) -> bool {
    matches!(
        resolution,
        Resolution::Merged(_) | Resolution::Conflict { .. }
    ) && !same_payload(local, remote)
}

impl Planner {
    /// Merges admitted remote records. `check_guard` is false only for deletes the user already
    /// confirmed.
    pub(super) fn merge_remote(
        &mut self,
        now: Duration,
        records: Vec<FileRecord>,
        check_guard: bool,
        out: &mut Vec<Command>,
    ) {
        let running = self.phase == Phase::Running;
        let mut steps = Vec::new();
        let mut planned = BTreeSet::new();
        for remote in records {
            let path = remote.path.clone();
            self.note_known_content(&remote);
            let Some((remote, combined)) = self.combine_with_waiting_step(remote) else {
                continue;
            };
            if let Some(failed) = self.failed.remove(&path) {
                let waiting = self.waiting.entry(path).or_default();
                waiting.extend(failed.records);
                waiting.push(remote);
                continue;
            }
            let entry = self.index.get(&path).cloned();
            let present = entry
                .as_ref()
                .is_some_and(|entry| entry.local == LocalState::Present)
                || self.unsent.contains_key(&path);
            if !self.settled(&path) || planned.contains(&path) || (present && !running) {
                self.waiting.entry(path).or_default().push(remote);
                continue;
            }
            let kind = remote.kind;
            let ignored =
                route_incoming(&remote, |path| self.config.is_ignored.matches(path, kind))
                    == IncomingRoute::RecordOnly;
            let Some(entry) = entry else {
                if ignored {
                    self.store(remote, LocalState::Ignored, None);
                } else if running {
                    planned.insert(path);
                    steps.push(Step {
                        resolution: combined,
                        ..Step::take(remote)
                    });
                } else {
                    self.store(remote, LocalState::NeedsScan, None);
                }
                continue;
            };
            let resolution = self.resolve(&entry.record, &remote);
            let resolves = publishes(&entry.record, &remote, &resolution);
            if entry.local == LocalState::Present && !ignored {
                if let Some(step) = Step::from_resolution(resolution, remote) {
                    planned.insert(path);
                    steps.push(Step {
                        resolution: resolves || combined,
                        ..step
                    });
                }
                continue;
            }
            // Not on disk here: keep the resolved record and touch nothing. Only a device that
            // holds the winner publishes a resolution (decision 64), so nobody is asked for
            // content its publisher never had.
            let Some(record) = resolution.record(remote) else {
                continue;
            };
            let local = if ignored {
                LocalState::Ignored
            } else {
                entry.local
            };
            self.store(record, local, entry.disk_name);
        }
        let guard = check_guard.then_some(DeleteSource::Incoming);
        self.run_steps(now, steps, guard, out);
    }

    /// Nothing is in flight at or above `path`, and no step waits there.
    pub(super) fn settled(&self, path: &NfcPath) -> bool {
        !self.ops.contains_key(path)
            && !self.ancestor_busy(path)
            && !self.blocked.contains_key(path)
            && !matches!(self.held.get(path), Some(Held::Remote(_)))
    }

    /// A record for a path whose step the guard holds or a full directory blocks. A newer
    /// record replaces the step; a concurrent one that merges without a copy replaces it with
    /// the merged record, which is then a resolution to publish (the bool); one that conflicts
    /// waits until the step has run, so the loser still gets its copy. `None` when the record
    /// needs nothing now.
    fn combine_with_waiting_step(&mut self, remote: FileRecord) -> Option<(FileRecord, bool)> {
        let path = remote.path.clone();
        let source = match (self.held.get(&path), self.blocked.get(&path)) {
            (Some(Held::Remote(step)), _) => step.source.clone(),
            (_, Some(step)) => step.source.clone(),
            _ => return Some((remote, false)),
        };
        let resolution = self.resolve(&source, &remote);
        let resolves = publishes(&source, &remote, &resolution);
        let combined = match resolution {
            Resolution::InSync | Resolution::KeepLocal => return None,
            Resolution::Conflict { .. } => {
                self.waiting.entry(path).or_default().push(remote);
                return None;
            }
            Resolution::TakeRemote => (remote, false),
            Resolution::Merged(merged) => (merged, resolves),
        };
        if matches!(self.held.get(&path), Some(Held::Remote(_))) {
            self.held.remove(&path);
        }
        self.blocked.remove(&path);
        Some(combined)
    }

    /// Resolves like [`conflict::resolve`], failing closed for content whose author may no
    /// longer write the path (decision 50): when the other record's author may, that content
    /// wins with the merged vectors, and the removed author's content gets no copy.
    pub(super) fn resolve(&self, local: &FileRecord, remote: &FileRecord) -> Resolution {
        let resolution = conflict::resolve(local, remote, self.config.mtime_tolerance_ns);
        let winner = match &resolution {
            Resolution::InSync => return resolution,
            Resolution::KeepLocal => local,
            Resolution::TakeRemote => remote,
            Resolution::Merged(record) | Resolution::Conflict { winner: record, .. } => record,
        };
        if self.content_author_allowed(winner) {
            return resolution;
        }
        let (allowed, unchanged) = if self.content_author_allowed(local) {
            (local, Resolution::KeepLocal)
        } else if self.content_author_allowed(remote) {
            (remote, Resolution::TakeRemote)
        } else {
            return resolution;
        };
        let version = local.version.merge(&remote.version);
        if version == allowed.version {
            return unchanged;
        }
        Resolution::Merged(FileRecord {
            version,
            content_version: local.content_version.merge(&remote.content_version),
            mode_version: local.mode_version.merge(&remote.mode_version),
            sequence: 0,
            ..allowed.clone()
        })
    }

    /// While resyncing, remembers every live content the cluster had at a path (decision 62).
    fn note_known_content(&mut self, record: &FileRecord) {
        if !self.resyncing() || record.deleted {
            return;
        }
        if let Some(content) = record.content {
            self.known_contents
                .entry(record.path.clone())
                .or_default()
                .insert(content);
        }
    }
}
