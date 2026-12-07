// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The commands that ask the daemon and print its answer as terse one-line rows.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use syncroh_node::api::{
    Command, DeviceKey, FolderRow, PathSample, ReloadSummary, Reply, SNAPSHOT_SUGGESTED_ENTRIES,
    TrashRow, fingerprint_text,
};
use syncroh_node::config::{self, Config, KeySource};
use syncroh_node::keys::{self, DeviceKeys, KeyBackend};
use syncroh_node::syncroh_core::crypto::Seed;
use syncroh_node::text::hex;

use crate::cli::{
    AdminCommand, ConflictCommand, DeviceCommand, FolderCommand, StoreCommand, TrashCommand,
};
use crate::client::{expect_done, request, try_request, unexpected};
use crate::paths::Paths;

pub fn status(paths: &Paths, verbose: bool) -> Result<()> {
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
    if !status.enrolled {
        out!("waiting for enrollment: an admin must add this device to the cluster spec");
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

pub fn device(paths: &Paths, command: DeviceCommand) -> Result<()> {
    match command {
        DeviceCommand::Key => device_key(paths),
        DeviceCommand::Keygen { file, name } => keygen(&file, name.as_deref()),
        DeviceCommand::List => {
            let Reply::Devices(devices) = request(paths, Command::DeviceList)? else {
                bail!("the daemon sent an unexpected answer to device list");
            };
            for device in devices {
                let mut flags = Vec::new();
                if device.this_device {
                    flags.push("this");
                }
                if device.admin {
                    flags.push("admin");
                }
                if device.connected {
                    flags.push("connected");
                }
                let groups = if device.groups.is_empty() {
                    String::new()
                } else {
                    format!(" groups={}", device.groups.join(","))
                };
                out!(
                    "{:<16} {} {}{groups}",
                    device.name,
                    short(&device.fingerprint),
                    flags.join(",")
                );
            }
            Ok(())
        }
        DeviceCommand::Remove { name } => {
            applied(request(
                paths,
                Command::DeviceRemove { name: name.clone() },
            )?)?;
            out!("removed device {name}");
            Ok(())
        }
    }
}

/// Waits until the daemon has scanned every folder, pulled from every connected peer and
/// finished the work that led to; lists files that kept changing meanwhile. Fails when a
/// folder is paused or stopped, since it did not sync.
pub fn sync(paths: &Paths) -> Result<()> {
    let reply = request(paths, Command::Sync)?;
    let Reply::Synced { still_changing } = reply else {
        return Err(unexpected(reply));
    };
    for (folder, path) in &still_changing {
        out!("still changing: {folder} {path}");
    }
    let reply = request(paths, Command::FolderList)?;
    let Reply::Folders(folders) = reply else {
        return Err(unexpected(reply));
    };
    let stalled: Vec<String> = folders
        .iter()
        .filter(|folder| folder.state != "running")
        .map(|folder| format!("not synced: folder {} {}", folder.id, folder.state))
        .collect();
    if stalled.is_empty() {
        out!("synced");
        return Ok(());
    }
    bail!("{}\nsee `syncroh status -v`", stalled.join("\n"))
}

/// `device key` asks the daemon; when none runs, it reads the key from its backend itself,
/// without ever creating one. A TPM-sealed key is readable only inside the service, so then it
/// asks for the daemon instead.
fn device_key(paths: &Paths) -> Result<()> {
    if let Some(reply) = try_request(paths, Command::DeviceKey)? {
        let Reply::DeviceKey(key) = reply else {
            return Err(unexpected(reply));
        };
        print_device_entry(&key);
        return Ok(());
    }
    let config = Config::load(&paths.config)?;
    if config.device.key_backend == KeySource::Tpm {
        bail!(
            "the device key is a TPM2-sealed systemd credential, which only the service can \
             decrypt; start the daemon (systemctl start syncroh) and run this again, or run it \
             as the service user inside the unit that loads the credential"
        );
    }
    let (backend, path) = keys::key_location(&paths.state_dir, &config.device)?;
    if !path.exists() {
        match backend {
            KeyBackend::File => bail!(
                "no device key at {} yet; `syncroh run` creates it at first start",
                path.display()
            ),
            KeyBackend::KeyFile => bail!(
                "no device key at {}, which device.key_file names; write one with `syncroh \
                 device keygen` (syncroh never creates it)",
                path.display()
            ),
            KeyBackend::Tpm => bail!("no sealed device key at {}", path.display()),
        }
    }
    let device = DeviceKeys::from_seed(keys::read_key_file(&path)?, backend);
    print_device_entry(&DeviceKey {
        name: config.device.name,
        fingerprint: fingerprint_text(&device.fingerprint()?),
        endpoint_id: hex(&device.endpoint_id()?),
    });
    Ok(())
}

fn keygen(file: &Path, name: Option<&str>) -> Result<()> {
    let seed = Seed::generate()?;
    keys::write_key_file(file, &seed)?;
    let device = DeviceKeys::from_seed(seed, KeyBackend::KeyFile);
    eprintln!(
        "wrote a new device key to {}; set `key_file` in that device's syncroh.toml",
        file.display()
    );
    print_device_entry(&DeviceKey {
        name: name.unwrap_or("NAME").to_owned(),
        fingerprint: fingerprint_text(&device.fingerprint()?),
        endpoint_id: hex(&device.endpoint_id()?),
    });
    Ok(())
}

/// The device as a `[[device]]` table for `cluster.toml`.
fn print_device_entry(key: &DeviceKey) {
    out!(
        "[[device]]\nname = \"{}\"\nfingerprint = \"{}\"\nendpoint_id = \"{}\"",
        key.name,
        key.fingerprint,
        key.endpoint_id
    );
}

pub fn folder(paths: &Paths, command: FolderCommand) -> Result<()> {
    match command {
        FolderCommand::Add { id, path, ignore } => {
            let path = std::path::absolute(&path)
                .with_context(|| format!("resolving {}", path.display()))?;
            reloaded(request(paths, Command::FolderAdd { id, path, ignore })?)
        }
        FolderCommand::List => {
            let Reply::Folders(folders) = request(paths, Command::FolderList)? else {
                bail!("the daemon sent an unexpected answer to folder list");
            };
            for folder in &folders {
                out!("{}", folder_line(folder));
            }
            Ok(())
        }
        FolderCommand::Remove { id } => reloaded(request(paths, Command::FolderRemove { id })?),
        FolderCommand::Share { id, devices } => {
            let shared = devices.join(", ");
            applied(request(
                paths,
                Command::FolderShare {
                    id: id.clone(),
                    devices,
                },
            )?)?;
            out!("shared folder {id} with {shared}");
            Ok(())
        }
        FolderCommand::Resume { id } => {
            expect_done(request(paths, Command::FolderResume { id: id.clone() })?)?;
            out!("resumed folder {id}");
            Ok(())
        }
        FolderCommand::Reject { id } => {
            expect_done(request(paths, Command::FolderReject { id: id.clone() })?)?;
            out!("rejected the held deletes in folder {id}; the files come back");
            Ok(())
        }
        FolderCommand::Rebind { id, yes } => rebind(paths, &id, yes),
    }
}

/// `folder rebind`: shows where the folder points and what identity file is there, warns that
/// its saved index stays, asks unless `yes`, then rebinds it.
fn rebind(paths: &Paths, id: &str, yes: bool) -> Result<()> {
    let id = id.to_owned();
    let Reply::Binding { path, found } = request(paths, Command::FolderBinding { id: id.clone() })?
    else {
        bail!("the daemon sent an unexpected answer to folder rebind");
    };
    out!("folder {id} points at {}", path.display());
    match &found {
        Some(text) => {
            out!("its .syncroh/identity names another folder or device:");
            for line in text.lines().take(10) {
                out!("  {line}");
            }
        }
        None => out!("its .syncroh/identity is missing"),
    }
    out!(
        "warning: the folder keeps its saved index. Every file it lists that is not in this \
         directory counts as deleted, on every device that shares the folder; the delete guard \
         holds large deletes until `syncroh folder resume`. Rebind only if this directory is \
         the folder's own, with its files in place."
    );
    if !yes {
        confirm_rebind()?;
    }
    expect_done(request(paths, Command::FolderRebind { id: id.clone() })?)?;
    out!("rebound folder {id}; it starts again");
    Ok(())
}

fn confirm_rebind() -> Result<()> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        bail!("not rebound: confirm in a terminal, or pass --yes");
    }
    eprint!("Rebind this folder to this directory? [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
        bail!("not rebound");
    }
    Ok(())
}

fn folder_line(folder: &FolderRow) -> String {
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
    ] {
        if count > 0 {
            line += &format!(" {label}={count}");
        }
    }
    line
}

/// `status -v`: what the counts on a folder's line stand for, and the first paths of each.
fn folder_details(folder: &FolderRow) {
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

fn reloaded(reply: Reply) -> Result<()> {
    let Reply::Reloaded(summary) = reply else {
        return Err(unexpected(reply));
    };
    let ReloadSummary {
        added,
        removed,
        restarted,
        ignore_changed,
        needs_restart,
    } = summary;
    for (label, ids) in [
        ("added", added),
        ("removed", removed),
        ("restarted", restarted),
        ("ignore patterns changed", ignore_changed),
    ] {
        for id in ids {
            out!("{label} folder {id}");
        }
    }
    for setting in needs_restart {
        out!("{setting} changes take effect after a restart");
    }
    Ok(())
}

/// Prints an apply's result, or the proposal it became; used by every command that edits the
/// cluster spec.
pub fn applied(reply: Reply) -> Result<()> {
    let (entries, head) = match reply {
        Reply::Applied { entries, head } => (entries, head),
        Reply::Proposed(row) => {
            crate::proposals::proposed(&row);
            return Ok(());
        }
        other => return Err(unexpected(other)),
    };
    out!(
        "applied {entries} log entr{}, head {head}",
        if entries == 1 { "y" } else { "ies" }
    );
    Ok(())
}

pub fn admin(paths: &Paths, command: AdminCommand) -> Result<()> {
    match command {
        AdminCommand::Promote { name, words_file } => {
            let head = crate::cluster::head_spec(paths)?;
            if head.device(&name).is_none() {
                bail!("the cluster spec lists no device {name:?}");
            }
            if head.admins.contains(&name) {
                bail!("{name:?} is already an admin");
            }
            let mut spec = head.clone();
            spec.admins.push(name.clone());
            crate::cluster::submit(paths, &head, spec, words_file.as_deref())?;
            out!("{name} is now an admin");
            Ok(())
        }
        AdminCommand::Demote { name } => {
            applied(request(paths, Command::AdminDemote { name: name.clone() })?)?;
            out!("{name} is no longer an admin");
            Ok(())
        }
    }
}

pub fn conflict(paths: &Paths, command: ConflictCommand) -> Result<()> {
    match command {
        ConflictCommand::List => {
            let mut start = Some(0);
            while let Some(from) = start {
                let reply = request(paths, Command::ConflictList { start: from })?;
                let Reply::Conflicts { rows, next } = reply else {
                    return Err(unexpected(reply));
                };
                for row in rows {
                    out!("{} {}", row.folder, row.path);
                }
                start = next;
            }
            Ok(())
        }
    }
}

pub fn trash(paths: &Paths, command: TrashCommand) -> Result<()> {
    match command {
        TrashCommand::List { folder } => {
            for row in trash_rows(paths, &folder)? {
                out!(
                    "{} {} {} {} {} {}",
                    row.id,
                    row.reason,
                    row.kind,
                    size(row.size),
                    age(row.trashed_at_s),
                    row.path
                );
            }
            Ok(())
        }
        TrashCommand::Restore { folder, entry } => {
            let rows = trash_rows(paths, &folder)?;
            let id = match rows.iter().find(|row| row.id == entry) {
                Some(row) => row.id.clone(),
                None => rows
                    .iter()
                    .filter(|row| row.path == entry)
                    .max_by_key(|row| row.trashed_at_s)
                    .map(|row| row.id.clone())
                    .with_context(|| format!("folder {folder}'s trash holds no {entry:?}"))?,
            };
            let reply = request(paths, Command::TrashRestore { folder, id })?;
            let Reply::Restored { path } = reply else {
                return Err(unexpected(reply));
            };
            out!("restored {path}");
            Ok(())
        }
    }
}

/// Every page of a folder's trash.
pub fn store(paths: &Paths, command: StoreCommand) -> Result<()> {
    match command {
        StoreCommand::Vacuum => {
            let reply = request(paths, Command::StoreVacuum)?;
            let Reply::Vacuumed { rows } = reply else {
                return Err(unexpected(reply));
            };
            let noun = if rows == 1 { "row" } else { "rows" };
            out!("removed {rows} archived {noun}");
            Ok(())
        }
    }
}

fn trash_rows(paths: &Paths, folder: &str) -> Result<Vec<TrashRow>> {
    let mut all = Vec::new();
    let mut start = Some(0);
    while let Some(from) = start {
        let command = Command::TrashList {
            folder: folder.to_owned(),
            start: from,
        };
        let reply = request(paths, command)?;
        let Reply::Trash { rows, next } = reply else {
            return Err(unexpected(reply));
        };
        all.extend(rows);
        start = next;
    }
    Ok(all)
}

/// `sha384:` and the first 16 hex digits, enough to tell devices apart in a listing.
fn short(fingerprint: &str) -> String {
    fingerprint.chars().take("sha384:".len() + 16).collect()
}

fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

fn age(at_s: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let seconds = now.saturating_sub(at_s);
    match seconds {
        0..60 => format!("{seconds}s-ago"),
        60..3600 => format!("{}m-ago", seconds / 60),
        3600..86_400 => format!("{}h-ago", seconds / 3600),
        _ => format!("{}d-ago", seconds / 86_400),
    }
}
