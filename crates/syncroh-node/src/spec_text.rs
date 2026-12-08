// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Text forms of a cluster spec, shared by the CLI and the web UI: `cluster.toml` as `cluster
//! export` writes it, and the changes between two specs as `cluster diff` and a proposal show
//! them.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use syncroh_core::log::EntryBody;
use syncroh_core::spec::{ClusterSpec, DEFAULT_ABSENCE_LIMIT_DAYS, DeviceEntry, FolderEntry};

use crate::api::fingerprint_text;
use crate::text::hex;

/// `cluster.toml` for `spec`. Settings at their defaults and empty lists are left out.
pub fn render(spec: &ClusterSpec) -> String {
    let mut text = String::from(
        "# Cluster spec. Edit it, then run `syncroh cluster diff` and `syncroh cluster apply`.\n",
    );
    let _ = writeln!(text, "format = {}", spec.format);
    if let Some(base) = spec.base {
        let _ = writeln!(text, "base = {}", quote(&base.to_string()));
    }
    if spec.approvals != 1 {
        let _ = writeln!(text, "approvals = {}", spec.approvals);
    }
    if spec.min_version != 1 {
        let _ = writeln!(text, "min_version = {}", spec.min_version);
    }
    if spec.absence_limit_days != DEFAULT_ABSENCE_LIMIT_DAYS {
        let _ = writeln!(text, "absence_limit_days = {}", spec.absence_limit_days);
    }
    let _ = writeln!(text, "admins = {}", list(&spec.admins));
    for device in &spec.devices {
        let _ = write!(
            text,
            "\n[[device]]\nname = {}\nfingerprint = {}\nendpoint_id = {}\n",
            quote(&device.name),
            quote(&fingerprint_text(&device.fingerprint)),
            quote(&hex(&device.endpoint_id)),
        );
        if !device.groups.is_empty() {
            let _ = writeln!(text, "groups = {}", list(&device.groups));
        }
    }
    for folder in &spec.folders {
        let _ = write!(text, "\n[[folder]]\nid = {}\n", quote(&folder.id));
        for (key, values) in folder_lists(folder) {
            if !values.is_empty() {
                let _ = writeln!(text, "{key} = {}", list(values));
            }
        }
    }
    text
}

/// A folder's name lists with their `cluster.toml` keys, in file order.
fn folder_lists(folder: &FolderEntry) -> [(&'static str, &[String]); 4] {
    [
        ("devices", &folder.devices),
        ("groups", &folder.groups),
        ("receive_only", &folder.receive_only),
        ("send_only", &folder.send_only),
    ]
}

/// A TOML basic string.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list(values: &[String]) -> String {
    let quoted: Vec<String> = values.iter().map(|value| quote(value)).collect();
    format!("[{}]", quoted.join(", "))
}

/// One line per change from `old` to `new`: `+` added, `-` removed, `~` changed.
pub fn diff(old: &ClusterSpec, new: &ClusterSpec) -> Vec<String> {
    let mut lines = Vec::new();
    let old_devices = by_name(&old.devices, |device| &device.name);
    let new_devices = by_name(&new.devices, |device| &device.name);
    for (name, device) in &new_devices {
        match old_devices.get(name) {
            None => lines.push(format!(
                "+ device {name} {}",
                fingerprint_text(&device.fingerprint)
            )),
            Some(before) => device_changes(&mut lines, before, device),
        }
    }
    for name in old_devices
        .keys()
        .filter(|name| !new_devices.contains_key(*name))
    {
        lines.push(format!("- device {name}"));
    }
    for admin in new
        .admins
        .iter()
        .filter(|admin| !old.admins.contains(admin))
    {
        lines.push(format!("+ admin {admin}"));
    }
    for admin in old
        .admins
        .iter()
        .filter(|admin| !new.admins.contains(admin))
    {
        lines.push(format!("- admin {admin}"));
    }
    let old_folders = by_name(&old.folders, |folder| &folder.id);
    let new_folders = by_name(&new.folders, |folder| &folder.id);
    for (id, folder) in &new_folders {
        match old_folders.get(id) {
            None => lines.push(format!("+ folder {id}{}", folder_summary(folder))),
            Some(before) => folder_changes(&mut lines, before, folder),
        }
    }
    for id in old_folders
        .keys()
        .filter(|id| !new_folders.contains_key(*id))
    {
        lines.push(format!("- folder {id}"));
    }
    if old.approvals != new.approvals {
        lines.push(format!(
            "~ approvals {} -> {}",
            old.approvals, new.approvals
        ));
    }
    if old.min_version != new.min_version {
        lines.push(format!(
            "~ min_version {} -> {}",
            old.min_version, new.min_version
        ));
    }
    if old.absence_limit_days != new.absence_limit_days {
        lines.push(format!(
            "~ absence_limit_days {} -> {}",
            old.absence_limit_days, new.absence_limit_days
        ));
    }
    let old_policies = by_name(&old.policies, |policy| &policy.name);
    let new_policies = by_name(&new.policies, |policy| &policy.name);
    for (name, policy) in &new_policies {
        match old_policies.get(name) {
            None => lines.push(format!("+ policy {name}")),
            Some(before) if before.source != policy.source => {
                lines.push(format!("~ policy {name}"));
            }
            Some(_) => {}
        }
    }
    for name in old_policies
        .keys()
        .filter(|name| !new_policies.contains_key(*name))
    {
        lines.push(format!("- policy {name}"));
    }
    lines
}

fn by_name<T>(items: &[T], name: impl Fn(&T) -> &String) -> BTreeMap<&str, &T> {
    items
        .iter()
        .map(|item| (name(item).as_str(), item))
        .collect()
}

fn device_changes(lines: &mut Vec<String>, before: &DeviceEntry, after: &DeviceEntry) {
    let name = &after.name;
    if before.fingerprint != after.fingerprint {
        lines.push(format!(
            "~ device {name} fingerprint {} -> {}",
            fingerprint_text(&before.fingerprint),
            fingerprint_text(&after.fingerprint)
        ));
    }
    if before.endpoint_id != after.endpoint_id {
        lines.push(format!(
            "~ device {name} endpoint_id {} -> {}",
            hex(&before.endpoint_id),
            hex(&after.endpoint_id)
        ));
    }
    if before.groups != after.groups {
        lines.push(format!(
            "~ device {name} groups {} -> {}",
            list(&before.groups),
            list(&after.groups)
        ));
    }
}

fn folder_summary(folder: &FolderEntry) -> String {
    let mut text = String::new();
    for (key, values) in folder_lists(folder) {
        if !values.is_empty() {
            let _ = write!(text, " {key}={}", values.join(","));
        }
    }
    text
}

fn folder_changes(lines: &mut Vec<String>, before: &FolderEntry, after: &FolderEntry) {
    for ((key, old), (_, new)) in folder_lists(before).into_iter().zip(folder_lists(after)) {
        if old != new {
            lines.push(format!(
                "~ folder {} {key} {} -> {}",
                after.id,
                list(old),
                list(new)
            ));
        }
    }
}

/// A proposal's change as [`diff`] lines against the head spec it builds on.
pub fn proposal_changes(head: &ClusterSpec, body: &EntryBody) -> Vec<String> {
    match body {
        EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. } => diff(head, spec),
        EntryBody::AdminRevoke { device } => {
            let name = head
                .devices
                .iter()
                .find(|entry| entry.fingerprint == *device)
                .map_or_else(|| fingerprint_text(device), |entry| entry.name.clone());
            vec![format!("- admin certificate of {name}")]
        }
        other => vec![other.kind().to_owned()],
    }
}
