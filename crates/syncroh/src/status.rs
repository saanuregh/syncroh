// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh status`: the daemon's status as terse one-line rows, once or after each change.

use std::io::{IsTerminal, Write};

use anyhow::{Context, Result, bail};
use syncroh_node::api::{Command, FolderRow, PathSample, Reply, SNAPSHOT_SUGGESTED_ENTRIES};
use syncroh_node::config;

use crate::client::{request, subscribe};
use crate::commands::{age, short};
use crate::paths::Paths;
/// With `watch`, prints the status again after each daemon event, clearing a terminal first
/// and separating the prints otherwise, until the daemon closes the stream.
pub fn status(paths: &Paths, verbose: bool, watch: bool) -> Result<()> {
    if !watch {
        return print_status(paths, verbose);
    }
    // Subscribed before the first print, so no change after it is missed.
    let mut events = subscribe(paths)?;
    let terminal = std::io::stdout().is_terminal() && crate::system::enable_escape_codes().is_ok();
    loop {
        if terminal {
            let mut stdout = std::io::stdout().lock();
            write!(stdout, "\x1b[H\x1b[2J").context("clearing the terminal")?;
        }
        print_status(paths, verbose)?;
        if events.next_event()?.is_none() {
            return Ok(());
        }
        if !terminal {
            out!("---");
        }
    }
}

fn print_status(paths: &Paths, verbose: bool) -> Result<()> {
    let Reply::Status(status) = request(paths, Command::Status)? else {
        bail!("the daemon sent an unexpected answer to status");
    };
    let device = &status.device;
    out!(
        "device {} {} (key: {})",
        device.name,
        short(&device.fingerprint),
        status.key_backend
    );
    if !status.in_cluster {
        out!(
            "not in a cluster: on an admin device run `syncroh device invite <name>`, then \
             `syncroh device join` here"
        );
    } else if !status.enrolled {
        out!("waiting for enrollment: an admin must add this device to the cluster spec");
    }
    if status.paused {
        out!("syncing is paused on this device; continue with `syncroh unpause`");
    }
    match status.peers.as_slice() {
        [] => out!("peers: none connected"),
        peers => out!("peers: {}", peers.join(", ")),
    }
    for folder in &status.folders {
        out!("{}", folder_line(folder));
        if verbose {
            folder_details(folder);
        }
    }
    if status.cluster_changes_conflict {
        out!(
            "warning: cluster changes conflict; resolve with `syncroh cluster export` + \
             `cluster apply`"
        );
    }
    if let Some(warning) = &status.ui_warning {
        out!("warning: {warning}; the daemon runs without its web UI");
    }
    if status.competing_root_rotations {
        out!("warning: competing root rotations; cluster changes are frozen");
    }
    if status.pruned_history_conflict {
        out!(
            "warning: an entry arrived for history this device pruned; cluster changes are \
             frozen; resolve with `syncroh cluster export` + `cluster apply`"
        );
    }
    if status.log_entries > SNAPSHOT_SUGGESTED_ENTRIES {
        out!(
            "the membership log holds {} entries; `syncroh cluster snapshot` (needs the \
             recovery words) prunes them",
            status.log_entries
        );
    }
    if let Some(root) = &status.root_rotated_to {
        let nixos = if config::is_managed(&paths.config).unwrap_or(false) {
            " (NixOS: services.syncroh.clusterRoot)"
        } else {
            ""
        };
        out!(
            "warning: root rotated; update [cluster] root to {root}{nixos} (until then a leaked \
             old root could still disrupt this device)"
        );
    }
    if status.enrolled && status.admins.is_empty() {
        out!(
            "warning: the spec names no admin; only the recovery words can change the cluster \
             (`syncroh admin promote`)"
        );
    }
    if let [admin] = status.admins.as_slice() {
        out!(
            "warning: {admin} is the only admin; promote a second device (`syncroh admin promote` \
             on it)"
        );
    }
    Ok(())
}

pub(crate) fn folder_line(folder: &FolderRow) -> String {
    let mut line = format!(
        "folder {} {} {}",
        folder.id,
        folder.state,
        folder.path.display()
    );
    if !folder.shared_with.is_empty() {
        line += &format!(" with {}", folder.shared_with.join(","));
    }
    if folder.busy {
        line += " busy";
    }
    for (label, count) in [
        ("pending", folder.pending_fetches),
        ("conflicts", folder.conflicts),
        ("not-scanned", folder.not_scanned),
        ("held-deletes", folder.held_deletes.count),
        ("not-sent", folder.unsent.count),
        ("waiting-scan", folder.waiting_scan.count),
        ("out-of-sync", folder.out_of_sync.count),
        ("not-stored", folder.not_stored_count()),
    ] {
        if count > 0 {
            line += &format!(" {label}={count}");
        }
    }
    line
}

/// `status -v`: what the counts on a folder's line stand for, and the first paths of each.
fn folder_details(folder: &FolderRow) {
    if !folder.acks.is_empty() {
        let heard: Vec<String> = folder
            .acks
            .iter()
            .map(|member| match member.heard_s {
                Some(at) => format!("{} {}", member.name, age(at)),
                None => format!("{} never", member.name),
            })
            .collect();
        out!("  acks: {}", heard.join(", "));
    }
    if !folder.compaction_waits_on.is_empty() {
        out!(
            "  compaction waits on {}",
            folder.compaction_waits_on.join(", ")
        );
    }
    if !folder.absent.is_empty() {
        out!(
            "  absent (no longer waited for): {}",
            folder.absent.join(", ")
        );
    }
    let held = &folder.held_deletes;
    if held.count > 0 {
        out!(
            "  {} delete{} held by the delete guard; confirm with `syncroh folder resume {}` or \
             undo with `syncroh folder reject {}`",
            held.count,
            plural(held.count),
            folder.id,
            folder.id
        );
        sample_lines(held);
    }
    let unsent = &folder.unsent;
    if unsent.count > 0 {
        out!(
            "  {} local edit{} not sent: this device may not write {} (receive-only or a policy \
             rule)",
            unsent.count,
            plural(unsent.count),
            if unsent.count == 1 { "it" } else { "them" }
        );
        sample_lines(unsent);
    }
    let waiting = &folder.waiting_scan;
    if waiting.count > 0 {
        out!(
            "  {} file{} with a conflicting incoming edit that waits until this device has \
             scanned the file, or for a newer edit where it cannot create the name",
            waiting.count,
            plural(waiting.count)
        );
        sample_lines(waiting);
    }
    let out_of_sync = &folder.out_of_sync;
    if out_of_sync.count > 0 {
        out!(
            "  {} path{} differ{} from the cluster; this send-only device keeps its version; \
             push it with `syncroh folder override {}`",
            out_of_sync.count,
            plural(out_of_sync.count),
            if out_of_sync.count == 1 { "s" } else { "" },
            folder.id
        );
        sample_lines(out_of_sync);
    }
    for row in &folder.not_stored {
        out!(
            "  {} file{} not stored on this device: {}",
            row.paths.count,
            plural(row.paths.count),
            row.why.note()
        );
        sample_lines(&row.paths);
    }
}

fn sample_lines(paths: &PathSample) {
    for path in &paths.sample {
        out!("    {path}");
    }
    if paths.count > paths.sample.len() {
        out!("    and {} more", paths.count - paths.sample.len());
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}
