// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The delete guard in the planner: local deletes gathered and judged together, deletes held
//! while it is paused, and the pause lifting by itself. The rule itself is in
//! [`crate::guard`].

use std::time::Duration;

use super::{Command, Held, PauseReason, Phase, Planner, Step};
use crate::guard::{DeleteSource, GuardDecision};
use crate::index::LocalState;
use crate::paths::NfcPath;

impl Planner {
    /// When the driver must send [`super::Event::Tick`] next: while local deletes are gathered
    /// for the delete guard (M3 decision 22) and the folder runs.
    pub fn wake_at(&self) -> Option<Duration> {
        if self.phase == Phase::Stopped {
            return None;
        }
        self.guard.gathered_due_at()
    }

    /// Whether the driver should send [`super::Event::Tick`] at `now`: the gathered local
    /// deletes are due, or the wall clock went back before the last of them. Other ticks
    /// change nothing.
    pub fn tick_due(&self, now: Duration) -> bool {
        self.phase != Phase::Stopped && self.guard.tick_due(now)
    }

    /// Deletes a scan found that this device may send: gathered to be judged together, or
    /// held at once while the guard is paused.
    pub(super) fn gather_local_deletes(
        &mut self,
        now: Duration,
        paths: Vec<NfcPath>,
        out: &mut Vec<Command>,
    ) {
        if self.guard.paused_by().is_none() {
            let live = self.live_files();
            self.guard.gather(now, paths, live);
            return;
        }
        let deletes = paths
            .into_iter()
            .map(|path| (path, Held::LocalDelete))
            .collect();
        let allowed = self.hold_if_tripped(now, DeleteSource::Local, deletes, out);
        self.send_local_deletes(now, allowed, out);
    }

    /// Judges the gathered local deletes once they are due, against the folder's live file
    /// count before the first of them: all are sent, or the folder pauses holding all of them.
    /// A path whose file is no longer one this device holds (ignored now, or a remote record
    /// took it) is dropped; one below a step in flight is scanned again once the step is done,
    /// as a scan there would be.
    pub(super) fn judge_gathered_deletes(&mut self, now: Duration, out: &mut Vec<Command>) {
        let Some((paths, live_before)) = self.guard.take_due(now) else {
            return;
        };
        let mut deletes = Vec::new();
        for path in paths {
            let Some(entry) = self.index.get(&path) else {
                continue;
            };
            if entry.local != LocalState::Present || entry.record.deleted {
                continue;
            }
            if self.ops.contains_key(&path) || self.ancestor_busy(&path) {
                self.deferred_scans.insert(path);
                continue;
            }
            deletes.push((path, Held::LocalDelete));
        }
        let allowed =
            self.hold_if_tripped_against(now, DeleteSource::Local, deletes, live_before, out);
        self.send_local_deletes(now, allowed, out);
    }

    /// Records and sends the tombstones of local deletes the guard let through; one the policy
    /// now refuses stays unsent.
    fn send_local_deletes(
        &mut self,
        now: Duration,
        deletes: Vec<(NfcPath, Held)>,
        out: &mut Vec<Command>,
    ) {
        let mut changes = Vec::new();
        for (path, _) in deletes {
            let Some(entry) = self.index.get(&path).cloned() else {
                continue;
            };
            if let Some(tombstone) = self.tombstone(now, &entry.record, out) {
                changes.push((tombstone, entry.disk_name));
            }
        }
        self.commit_local(changes, out);
    }

    /// A remote record merged at a path whose local delete the guard gathers or holds, into a
    /// version with the content this device's user deleted (as a peer's delete of an older
    /// version merges into the newer one): applying it would fetch back the file the user
    /// deleted, which no other device may hold. The delete stays pending instead. A merge
    /// that also makes a copy of a remote loser is applied as usual.
    pub(super) fn keeps_local_delete(&self, step: &Step) -> bool {
        let path = &step.target.path;
        self.local_delete_pending(path)
            && !step.target.deleted
            && step.remote_copy.is_none()
            && self
                .synced_record(path)
                .is_some_and(|record| record.same_content(&step.target))
    }

    /// This device's user deleted the file at `path`, and the guard holds or gathers the delete.
    pub(super) fn local_delete_pending(&self, path: &NfcPath) -> bool {
        matches!(self.held.get(path), Some(Held::LocalDelete)) || self.guard.is_gathered(path)
    }

    /// Drops a delete the guard holds or gathers for a file gone from disk; a held remote step
    /// stays.
    pub(super) fn release_local_delete(&mut self, path: &NfcPath) {
        if matches!(self.held.get(path), Some(Held::LocalDelete)) {
            self.held.remove(path);
        }
        self.guard.release_gathered(path);
    }

    /// Holds `deletes` when the guard trips, and returns the ones that may go ahead.
    pub(super) fn hold_if_tripped(
        &mut self,
        now: Duration,
        source: DeleteSource,
        deletes: Vec<(NfcPath, Held)>,
        out: &mut Vec<Command>,
    ) -> Vec<(NfcPath, Held)> {
        let live = self.live_files();
        self.hold_if_tripped_against(now, source, deletes, live, out)
    }

    /// [`Planner::hold_if_tripped`] with the folder's live file count before these deletes.
    /// Once the guard trips, the local deletes still gathered are held as well: every delete
    /// then waits for the user.
    fn hold_if_tripped_against(
        &mut self,
        now: Duration,
        source: DeleteSource,
        mut deletes: Vec<(NfcPath, Held)>,
        live: u64,
        out: &mut Vec<Command>,
    ) -> Vec<(NfcPath, Held)> {
        if deletes.is_empty() {
            return deletes;
        }
        let was_paused = self.guard.paused_by().is_some();
        let count = u64::try_from(deletes.len()).unwrap_or(u64::MAX);
        if self.guard.check(now, source, count, live) == GuardDecision::Allow {
            return deletes;
        }
        if !was_paused {
            out.push(Command::PauseFolder(PauseReason::DeleteGuard(source)));
        }
        let gathered = self.guard.take_gathered();
        deletes.extend(gathered.into_iter().map(|path| (path, Held::LocalDelete)));
        for (path, held) in deletes {
            // A held remote step keeps its record; the local delete it meets waits behind it.
            let keeps_remote = matches!(held, Held::LocalDelete)
                && matches!(self.held.get(&path), Some(Held::Remote(_)));
            if !keeps_remote {
                self.held.insert(path, held);
            }
        }
        Vec::new()
    }

    /// A scan found every file whose delete the guard held back on disk: nothing is left to
    /// confirm, so the pause lifts. Only a scan does this, so the disk is known to hold them; a
    /// newer record that replaced a held delete leaves the pause, since applying it may still
    /// fail and the next scan see the file gone again. Incoming deletes waiting to merge again
    /// (as after a restart, before they are held) keep it too.
    pub(super) fn lift_guard_if_released(&mut self, scan_with_holds: bool) {
        let incoming_delete_waits = self.waiting.values().flatten().any(|record| record.deleted);
        if scan_with_holds
            && self.held.is_empty()
            && !incoming_delete_waits
            && self.guard.paused_by().is_some()
        {
            self.guard.resume();
        }
    }
}
