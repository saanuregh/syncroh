// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Mass-delete guard over a sliding window (decisions 41 and 55).

use std::time::Duration;

use serde::{Deserialize, Serialize};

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

/// One guard per folder. Local and incoming deletes share one window, so a mix of both also
/// trips it, and once tripped every further delete in either direction is held.
#[derive(Clone, Debug)]
pub struct DeleteGuard {
    settings: GuardSettings,
    window: Vec<DeleteBatch>,
    paused_by: Option<DeleteSource>,
}

impl DeleteGuard {
    pub fn new(settings: GuardSettings) -> DeleteGuard {
        DeleteGuard {
            settings,
            window: Vec::new(),
            paused_by: None,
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

    /// A guard that continues from `state`.
    pub fn restore(settings: GuardSettings, state: GuardState) -> DeleteGuard {
        DeleteGuard {
            settings,
            window: state.window,
            paused_by: state.paused_by,
        }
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
