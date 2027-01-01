// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The receive path: merge admitted remote records into the index and plan their steps.

use std::collections::BTreeSet;
use std::time::Duration;

use super::limits::lacks_kind;
use super::names::lacks_name;
use super::unmerged::awaits_holding;
use super::{Command, Held, Phase, Planner, Step};
use crate::conflict::{self, Resolution, same_payload};
use crate::guard::DeleteSource;
use crate::ignore::{IncomingRoute, route_incoming};
use crate::index::{FileRecord, LocalState, VectorOrder};

/// How many records per path a resync remembers.
const KNOWN_RECORDS_LIMIT: usize = 64;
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
    /// Merges admitted remote records; their deletes count for the guard. A send-only device
    /// holds them back instead.
    pub(super) fn merge_remote(
        &mut self,
        now: Duration,
        records: Vec<FileRecord>,
        out: &mut Vec<Command>,
    ) {
        if self.send_only {
            for remote in records {
                self.hold_back(remote);
            }
            return;
        }
        let running = self.phase == Phase::Running;
        let mut steps = Vec::new();
        let mut planned = BTreeSet::new();
        let mut cancelled = Vec::new();
        for remote in records {
            let path = remote.path.clone();
            self.note_known_record(&remote);
            let Some((remote, combined)) = self.combine_with_waiting_step(remote) else {
                continue;
            };
            if let Some(failed) = self.failed.remove(&path) {
                let waiting = self.waiting.entry(path).or_default();
                waiting.extend(failed.records);
                waiting.push(remote);
                continue;
            }
            if !planned.contains(&path) {
                self.supersede_fetch(&remote, &mut cancelled);
            }
            let entry = self.index.get(&path).cloned();
            let present = entry
                .as_ref()
                .is_some_and(|entry| entry.local == LocalState::Present)
                || self.unsent.contains_key(&path);
            let lacks_kind = entry.as_ref().is_some_and(|entry| lacks_kind(entry.local));
            if !self.settled(&path)
                || planned.contains(&path)
                || ((present || lacks_kind) && !running)
            {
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
            // content its publisher never had. A conflict at a path this device will hold
            // waits unmerged until it does (decision 68).
            if matches!(resolution, Resolution::Conflict { .. })
                && !ignored
                && awaits_holding(&entry)
            {
                self.hold_unmerged(remote);
                continue;
            }
            let source = (lacks_kind && !ignored).then(|| remote.clone());
            let Some(record) = resolution.record(remote) else {
                continue;
            };
            // Only a symlink could not be held here, and this is none: it applies as where
            // nothing is on disk.
            if let Some(source) = source
                && self.refused_kind(&record).is_none()
            {
                planned.insert(path);
                steps.push(Step {
                    resolution: resolves || combined,
                    source,
                    ..Step::take(record)
                });
                continue;
            }
            let local = if ignored {
                LocalState::Ignored
            } else {
                entry.local
            };
            self.names_freed |= lacks_name(entry.local);
            self.store(record, local, entry.disk_name);
        }
        self.run_steps(now, steps, Some(DeleteSource::Incoming), out);
        self.cancel_unwanted(cancelled, out);
    }

    /// Nothing is in flight at or above `path`, no step waits there, and no local delete there
    /// waits for the delete guard's judgement: records merge against the tombstone it records,
    /// or against the file if it comes back.
    pub(super) fn settled(&self, path: &NfcPath) -> bool {
        !self.ops.contains_key(path)
            && !self.ancestor_busy(path)
            && !self.blocked.contains_key(path)
            && !matches!(self.held.get(path), Some(Held::Remote(_)))
            && !self.guard.is_gathered(path)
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

    /// While resyncing, remembers the records the cluster had at a path (decision 62), the
    /// latest [`KNOWN_RECORDS_LIMIT`]; one forgotten makes a local copy a conflict copy
    /// rather than trash.
    fn note_known_record(&mut self, record: &FileRecord) {
        if !self.resync_rules_apply_at(&record.path) {
            return;
        }
        let known = self.known_records.entry(record.path.clone()).or_default();
        if !known.contains(record) {
            known.push(record.clone());
            if known.len() > KNOWN_RECORDS_LIMIT {
                known.remove(0);
            }
        }
    }

    /// While resyncing: whether `content` at `path` is a version the cluster had and a user
    /// then replaced or deleted (a record whose content vector is its whole vector includes
    /// it), so a local copy of it may go to trash (decision 62). A conflict's loser was
    /// merged into the winner's vectors, not replaced, so a copy of it is kept.
    pub(super) fn replaced_version(&self, path: &NfcPath, content: [u8; 32]) -> bool {
        let Some(known) = self.known_records.get(path) else {
            return false;
        };
        let replaced = |seen: &FileRecord| {
            known.iter().any(|later| {
                later.content_version == later.version
                    && seen.content_version.compare(&later.content_version) == VectorOrder::Lesser
            })
        };
        known
            .iter()
            .any(|seen| !seen.deleted && seen.content == Some(content) && replaced(seen))
    }
}
