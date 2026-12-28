// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The UI's glyphs for the states [`crate::api::overview`] decides: ✓ synced, ↻ syncing,
//! ↓ fetching, ● connected, ○ offline, ! held or needs you, ‖ paused, ■ stopped, ✕ failed,
//! … waiting. Normal states are plain text; only exceptions are pills. The detail is in the
//! tooltip.

use super::html::{StateLabel, span};
use crate::api::overview::{Health, State, folder_state};
use crate::api::{DeviceRow, FolderRow};

fn label(state: State) -> StateLabel {
    let (class, glyph) = match state.health {
        Health::Failed => ("bad", "✕"),
        Health::Stopped => ("bad", "■"),
        Health::NeedsYou => ("warn", "!"),
        Health::Paused => ("warn", "‖"),
        Health::NotInCluster | Health::WaitingToJoin => ("wait", "…"),
        Health::Fetching => ("busy", "↓"),
        Health::Syncing => ("busy", "↻"),
        Health::Offline => ("off", "○"),
        Health::Synced => ("ok", "✓"),
    };
    StateLabel::new(class, glyph, state.label).tip(state.detail)
}

pub(super) fn folder(folder: &FolderRow) -> StateLabel {
    label(folder_state(folder))
}

/// The whole device's state in the overview's header, where a stopped folder shows as ✕ too.
pub(super) fn overall(state: State) -> StateLabel {
    let stopped = state.health == Health::Stopped;
    let mut label = label(state);
    if stopped {
        label.glyph = "✕";
    }
    label
}

pub(super) fn device(device: &DeviceRow, now_s: u64) -> StateLabel {
    if device.this_device {
        return StateLabel::new("ok", "●", "this device").tip("The device this page runs on.");
    }
    if device.connected {
        return StateLabel::new("ok", "●", "connected").tip("Connected right now.");
    }
    match device.heard_s {
        Some(at) => {
            let ago = span(now_s.saturating_sub(at));
            StateLabel::new("off", "○", format!("offline · {ago}")).tip(format!(
                "Last heard {ago} ago: its newest folder acknowledgement this device holds."
            ))
        }
        None => StateLabel::new("off", "○", "never seen")
            .tip("In the spec, but no folder acknowledgement from it has reached this device yet."),
    }
}
