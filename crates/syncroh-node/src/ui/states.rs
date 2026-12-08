// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The UI's state words: what a folder, a device and the whole node show, as a glyph and a
//! plain word, with the detail in the tooltip. Normal states are plain text; only exceptions
//! are pills: ✓ synced, ↻ syncing, ↓ fetching, ● connected, ○ offline, ! held or needs you,
//! ‖ paused, ■ stopped, ✕ failed, … waiting.

use super::html::{StateLabel, count, span};
use crate::api::folder_rows::{HELD_INCOMING, HELD_LOCAL, MARKER_MISSING, RUNNING};
use crate::api::{DeviceRow, FolderRow};

/// Which side's deletes the delete guard holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Held {
    Local,
    Incoming,
}

pub(super) fn held(folder: &FolderRow) -> Option<Held> {
    match folder.state.as_str() {
        HELD_LOCAL => Some(Held::Local),
        HELD_INCOMING => Some(Held::Incoming),
        _ => None,
    }
}

/// Stopped or failed: the folder does not sync until someone fixes it.
pub(super) fn broken(folder: &FolderRow) -> bool {
    folder.state.starts_with("stopped:") || folder.state.starts_with("failed:")
}

/// The reason after `paused: `, `stopped: ` or `failed: `.
pub(super) fn reason(folder: &FolderRow) -> &str {
    folder
        .state
        .split_once(": ")
        .map_or(folder.state.as_str(), |(_, reason)| reason)
}

pub(super) fn folder(folder: &FolderRow) -> StateLabel {
    let n = folder.held_deletes.count;
    match folder.state.as_str() {
        HELD_LOCAL => StateLabel::new("warn", "!", format!("held · {n} deletes")).tip(format!(
            "The delete guard holds {} on this device. Send them or bring the files back.",
            count(n, "delete")
        )),
        HELD_INCOMING => StateLabel::new("warn", "!", format!("held · {n} incoming")).tip(format!(
            "The delete guard holds {} from other devices. Apply them or keep the files.",
            count(n, "delete")
        )),
        MARKER_MISSING => StateLabel::new("warn", "‖", "paused · no marker")
            .tip("The .syncroh marker is missing. Is the disk mounted?"),
        RUNNING => running(folder),
        state if state.starts_with("paused:") => {
            StateLabel::new("warn", "‖", "paused").tip(reason(folder))
        }
        state if state.starts_with("stopped: .syncroh/identity") => {
            StateLabel::new("bad", "■", "stopped · wrong folder").tip(reason(folder))
        }
        state if state.starts_with("stopped:") => {
            StateLabel::new("bad", "■", "stopped").tip(reason(folder))
        }
        _ => StateLabel::new("bad", "✕", "failed").tip(reason(folder)),
    }
}

fn running(folder: &FolderRow) -> StateLabel {
    let out_of_sync = folder.out_of_sync.count;
    if out_of_sync > 0 {
        return StateLabel::new("warn", "!", format!("{out_of_sync} out of sync")).tip(format!(
            "Send-only: {} differ from the cluster. Override pushes this device's version.",
            count(out_of_sync, "path")
        ));
    }
    if folder.pending_fetches > 0 {
        return StateLabel::new("busy", "↓", format!("fetching {}", folder.pending_fetches)).tip(
            format!(
                "{} still to fetch from other devices.",
                count(folder.pending_fetches, "file")
            ),
        );
    }
    if folder.busy {
        return StateLabel::new("busy", "↻", "syncing")
            .tip("Scanning, applying or pulling changes.");
    }
    StateLabel::new("ok", "✓", "synced").tip("Nothing to send or fetch.")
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

/// What the whole node shows in the overview's header: one state, worst first.
pub(super) struct Overall<'a> {
    pub folders: &'a [FolderRow],
    pub enrolled: bool,
    /// Rows in "Needs you".
    pub needs: usize,
    pub connected: usize,
    pub others: usize,
}

pub(super) fn overall(state: &Overall<'_>) -> StateLabel {
    let broken: Vec<&str> = state
        .folders
        .iter()
        .filter(|folder| broken(folder))
        .map(|folder| folder.id.as_str())
        .collect();
    if !broken.is_empty() {
        let failed = state
            .folders
            .iter()
            .any(|folder| folder.state.starts_with("failed:"));
        let word = if failed { "failed" } else { "stopped" };
        return StateLabel::new(
            "bad",
            "✕",
            format!("{} {word}", count(broken.len(), "folder")),
        )
        .tip(format!("Not syncing until fixed: {}.", broken.join(", ")));
    }
    if state.needs > 0 {
        return StateLabel::new("warn", "!", format!("{} need you", state.needs))
            .tip("Held deletes, conflicts or proposals wait for a decision. See Needs you.");
    }
    if !state.enrolled {
        return StateLabel::new("wait", "…", "waiting to be added").tip(
            "This device pinned its cluster and waits for a member to bring it the cluster's log.",
        );
    }
    let fetching: usize = state
        .folders
        .iter()
        .map(|folder| folder.pending_fetches)
        .sum();
    if fetching > 0 {
        return StateLabel::new(
            "busy",
            "↓",
            format!("syncing · {}", count(fetching, "file")),
        )
        .tip("Work in progress, nothing to decide.");
    }
    if state.folders.iter().any(|folder| folder.busy) {
        return StateLabel::new("busy", "↻", "syncing").tip("Work in progress, nothing to decide.");
    }
    if state.others > 0 && state.connected == 0 {
        return StateLabel::new("off", "○", "no device online")
            .tip("Up to date as far as this device knows.");
    }
    StateLabel::new("ok", "✓", "all synced").tip("Every folder is synced and nothing waits.")
}
