// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Mass-delete guard over a sliding window (decisions 41 and 55), and the gathering of local
//! deletes before it judges them (M3 decision 22).
//!
//! One `rm -r` can reach the planner as several scans: the watcher's debounce splits events
//! that straddle a tick, and a rescan of files the daemon just wrote lands on a later delete.
//! Judged scan by scan, a first part at or under the threshold would go out before the folder
//! pauses. So local deletes are gathered, unsent, until the folder has had no new local delete
//! for [`GATHER_QUIET`], or [`GATHER_LONGEST`] after the first, and then judged as one batch
//! against the folder's file count before the first of them. Incoming deletes are judged per
//! batch: a remote batch is already one unit. Gathered deletes are not saved: after a restart
//! the full scan finds the missing files again.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::paths::NfcPath;

/// How long a folder must go without a new local delete before the gathered ones are judged;
/// longer than the watcher's 1 s debounce, so the scans of one `rm -r` fall within it.
pub const GATHER_QUIET: Duration = Duration::from_secs(2);

/// The longest a local delete waits to be judged, so a steady stream of deletes is still sent.
pub const GATHER_LONGEST: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardSettings {
    pub percent: u8,
    pub min_files: u64,
    pub window: Duration,
}

impl Default for GuardSettings {
    fn default() -> GuardSettings {
        GuardSettings {
            percent: 50,
            min_files: 100,
            window: Duration::from_secs(600),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeleteSource {
    Local,
    Incoming,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    /// Hold these deletes until `syncroh folder resume` confirms.
    Pause,
}

/// Deletes counted at one time, with the folder's live file count before them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteBatch {
    pub at: Duration,
    pub count: u64,
    pub live_before: u64,
}

/// What a guard must keep across a restart: its pause and the deletes in its window, so a
/// restart neither releases held deletes nor forgets the deletes already counted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardState {
    pub paused_by: Option<DeleteSource>,
    pub window: Vec<DeleteBatch>,
}

/// Local deletes not judged yet: files gone from disk whose tombstones are neither recorded
/// nor sent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Gathered {
    paths: BTreeSet<NfcPath>,
    first_at: Duration,
    last_at: Duration,
    /// The folder's live file count before the first of them.
    live_before: u64,
}

/// One guard per folder. Local and incoming deletes share one window, so a mix of both also
/// trips it, and once tripped every further delete in either direction is held.
#[derive(Clone, Debug)]
pub struct DeleteGuard {
    settings: GuardSettings,
    window: Vec<DeleteBatch>,
    paused_by: Option<DeleteSource>,
    gathered: Option<Gathered>,
}

impl DeleteGuard {
    pub fn new(settings: GuardSettings) -> DeleteGuard {
        DeleteGuard {
            settings,
            window: Vec::new(),
            paused_by: None,
            gathered: None,
        }
    }

    /// Call before sending or applying `deletes` deletes. `now` is wall-clock time since the
    /// Unix epoch and may jump; a batch stays counted while it is less than one window away from
    /// `now` in either direction. `live_files` is the folder's live file count before these
    /// deletes. The window's baseline is the count before the earliest recorded batch still in
    /// it, so a slow mass delete is still measured against the folder's size when it began.
    pub fn check(
        &mut self,
        now: Duration,
        source: DeleteSource,
        deletes: u64,
        live_files: u64,
    ) -> GuardDecision {
        if self.paused_by.is_some() {
            return GuardDecision::Pause;
        }
        if deletes == 0 {
            return GuardDecision::Allow;
        }
        // `retain` rather than popping from the front: after the wall clock jumps backwards
        // the oldest batch is no longer first in time, and batches dated more than one window
        // into the future would otherwise stay forever.
        let window = self.settings.window;
        self.window.retain(|batch| now.abs_diff(batch.at) < window);
        self.window.push(DeleteBatch {
            at: now,
            count: deletes,
            live_before: live_files,
        });
        let deleted = self.deletes_in_window();
        let baseline = self
            .window
            .first()
            .map_or(live_files, |oldest| oldest.live_before);
        let over_count = deleted > self.settings.min_files;
        let over_share =
            u128::from(deleted) * 100 > u128::from(self.settings.percent) * u128::from(baseline);
        if over_count && over_share {
            self.paused_by = Some(source);
            GuardDecision::Pause
        } else {
            GuardDecision::Allow
        }
    }

    /// A guard that continues from `state`, with nothing gathered.
    pub fn restore(settings: GuardSettings, state: GuardState) -> DeleteGuard {
        DeleteGuard {
            settings,
            window: state.window,
            paused_by: state.paused_by,
            gathered: None,
        }
    }

    /// Gathers local deletes a scan found, to be judged with the ones before and after them.
    /// `live_files` is the folder's live file count before these deletes; only the first
    /// gather's count is kept. Call only while not paused: a paused guard holds every delete.
    pub fn gather(&mut self, now: Duration, paths: Vec<NfcPath>, live_files: u64) {
        if paths.is_empty() {
            return;
        }
        self.restart_if_clock_went_back(now);
        let gathered = self.gathered.get_or_insert_with(|| Gathered {
            paths: BTreeSet::new(),
            first_at: now,
            last_at: now,
            live_before: live_files,
        });
        gathered.paths.extend(paths);
        gathered.last_at = now;
    }

    /// The wall clock went back before the last gathered delete: the gathering starts again
    /// at `now`, so the quiet period and the longest wait both count from there. Judging at
    /// once would send a first part of one `rm -r` alone. A clock that jumps forward cannot be
    /// told apart from time passing, so it may still end a gathering early.
    fn restart_if_clock_went_back(&mut self, now: Duration) {
        if let Some(gathered) = &mut self.gathered
            && now < gathered.last_at
        {
            gathered.first_at = now;
            gathered.last_at = now;
        }
    }

    pub fn is_gathered(&self, path: &NfcPath) -> bool {
        self.gathered
            .as_ref()
            .is_some_and(|gathered| gathered.paths.contains(path))
    }

    pub fn gathered(&self) -> impl Iterator<Item = &NfcPath> {
        self.gathered
            .iter()
            .flat_map(|gathered| gathered.paths.iter())
    }

    /// Drops a gathered delete whose file is back on disk, or whose path a remote record took.
    /// The gathering ends with its last delete, so the next one starts a new quiet period
    /// against the count before it.
    pub fn release_gathered(&mut self, path: &NfcPath) {
        if let Some(gathered) = &mut self.gathered {
            gathered.paths.remove(path);
            if gathered.paths.is_empty() {
                self.gathered = None;
            }
        }
    }

    /// When the gathered deletes are due to be judged: after the quiet period since the last
    /// one, or the longest wait since the first, whichever comes first.
    pub fn gathered_due_at(&self) -> Option<Duration> {
        let gathered = self.gathered.as_ref()?;
        Some((gathered.last_at + GATHER_QUIET).min(gathered.first_at + GATHER_LONGEST))
    }

    /// Whether the driver should wake the planner at `now`: the gathered deletes are due, or
    /// the wall clock went back before the last of them, which restarts the gathering.
    pub fn tick_due(&self, now: Duration) -> bool {
        self.gathered.as_ref().is_some_and(|gathered| {
            now < gathered.last_at || self.gathered_due_at().is_some_and(|due| now >= due)
        })
    }

    /// Takes the gathered deletes once they are due at `now`, with the folder's live file count
    /// before the first of them, for [`DeleteGuard::check`]. After the wall clock went back the
    /// gathering restarts at `now` instead, so a clock set back never keeps deletes unsent for
    /// longer than [`GATHER_LONGEST`] from then.
    pub fn take_due(&mut self, now: Duration) -> Option<(Vec<NfcPath>, u64)> {
        self.restart_if_clock_went_back(now);
        if !self.gathered_due_at().is_some_and(|due| now >= due) {
            return None;
        }
        let gathered = self.gathered.take()?;
        Some((gathered.paths.into_iter().collect(), gathered.live_before))
    }

    /// Takes every gathered delete at once, as when the guard pauses and holds them all.
    pub fn take_gathered(&mut self) -> Vec<NfcPath> {
        self.gathered
            .take()
            .map(|gathered| gathered.paths.into_iter().collect())
            .unwrap_or_default()
    }

    pub fn state(&self) -> GuardState {
        GuardState {
            paused_by: self.paused_by,
            window: self.window.clone(),
        }
    }

    pub fn deletes_in_window(&self) -> u64 {
        self.window.iter().map(|batch| batch.count).sum()
    }

    /// The direction of the batch that tripped the guard, while paused.
    pub fn paused_by(&self) -> Option<DeleteSource> {
        self.paused_by
    }

    /// The user confirmed: the held deletes go ahead without another check, and the window
    /// starts empty.
    pub fn resume(&mut self) {
        self.paused_by = None;
        self.window.clear();
    }
}
