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

/// One change between two specs, or a proposal that is not a spec change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecChange {
    DeviceAdded {
        name: String,
        fingerprint: String,
    },
    DeviceRemoved {
        name: String,
    },
    DeviceFingerprint {
        name: String,
        old: String,
        new: String,
    },
    DeviceEndpoint {
        name: String,
        old: String,
        new: String,
    },
    DeviceGroups {
        name: String,
        old: Vec<String>,
        new: Vec<String>,
    },
    AdminAdded {
        name: String,
    },
    AdminRemoved {
        name: String,
    },
    FolderAdded {
        folder: FolderEntry,
    },
    FolderRemoved {
        id: String,
    },
    /// One of a folder's name lists, by its `cluster.toml` key.
    FolderList {
        id: String,
        key: &'static str,
        old: Vec<String>,
        new: Vec<String>,
    },
    Approvals {
        old: u32,
        new: u32,
    },
    MinVersion {
        old: u32,
        new: u32,
    },
    AbsenceLimit {
        old: u32,
        new: u32,
    },
    PolicyAdded {
        name: String,
    },
    PolicyChanged {
        name: String,
    },
    PolicyRemoved {
        name: String,
    },
    AdminCertRevoked {
        name: String,
    },
    /// A log entry that changes no spec, by its kind.
    Other {
        kind: &'static str,
    },
}

impl SpecChange {
    /// The CLI line: `+` added, `-` removed, `~` changed.
    pub fn line(&self) -> String {
        match self {
            Self::DeviceAdded { name, fingerprint } => format!("+ device {name} {fingerprint}"),
            Self::DeviceRemoved { name } => format!("- device {name}"),
            Self::DeviceFingerprint { name, old, new } => {
                format!("~ device {name} fingerprint {old} -> {new}")
            }
            Self::DeviceEndpoint { name, old, new } => {
                format!("~ device {name} endpoint_id {old} -> {new}")
            }
            Self::DeviceGroups { name, old, new } => {
                format!("~ device {name} groups {} -> {}", list(old), list(new))
            }
            Self::AdminAdded { name } => format!("+ admin {name}"),
            Self::AdminRemoved { name } => format!("- admin {name}"),
            Self::FolderAdded { folder } => {
                format!("+ folder {}{}", folder.id, folder_summary(folder))
            }
            Self::FolderRemoved { id } => format!("- folder {id}"),
            Self::FolderList { id, key, old, new } => {
                format!("~ folder {id} {key} {} -> {}", list(old), list(new))
            }
            Self::Approvals { old, new } => format!("~ approvals {old} -> {new}"),
            Self::MinVersion { old, new } => format!("~ min_version {old} -> {new}"),
            Self::AbsenceLimit { old, new } => format!("~ absence_limit_days {old} -> {new}"),
            Self::PolicyAdded { name } => format!("+ policy {name}"),
            Self::PolicyChanged { name } => format!("~ policy {name}"),
            Self::PolicyRemoved { name } => format!("- policy {name}"),
            Self::AdminCertRevoked { name } => format!("- admin certificate of {name}"),
            Self::Other { kind } => (*kind).to_owned(),
        }
    }

    /// A plain-English sentence for the web UI.
    pub fn sentence(&self) -> String {
        match self {
            Self::DeviceAdded { name, .. } => format!("Add device {name}"),
            Self::DeviceRemoved { name } => format!("Remove device {name}"),
            Self::DeviceFingerprint { name, .. } => format!("Change {name}'s fingerprint"),
            Self::DeviceEndpoint { name, .. } => format!("Change {name}'s endpoint ID"),
            Self::DeviceGroups { name, old, new } => {
                let (added, removed) = added_removed(old, new);
                both(
                    (!added.is_empty()).then(|| format!("Put {name} in {}", groups_phrase(&added))),
                    (!removed.is_empty())
                        .then(|| format!("Take {name} out of {}", groups_phrase(&removed))),
                )
            }
            Self::AdminAdded { name } => format!("Make {name} an admin"),
            Self::AdminRemoved { name } => format!("Remove {name} as an admin"),
            Self::FolderAdded { folder } => {
                let mut members = folder.devices.clone();
                if !folder.groups.is_empty() {
                    members.push(groups_phrase(&folder.groups.iter().collect::<Vec<_>>()));
                }
                let mut text = if members.is_empty() {
                    format!("Add folder {}", folder.id)
                } else {
                    format!("Share {} with {}", folder.id, join(&members))
                };
                for (role, names) in [
                    ("receive-only", &folder.receive_only),
                    ("send-only", &folder.send_only),
                ] {
                    if !names.is_empty() {
                        let verb = if names.len() == 1 { "is" } else { "are" };
                        let _ = write!(text, "; {} {verb} {role}", join(names));
                    }
                }
                text
            }
            Self::FolderRemoved { id } => format!("Stop sharing {id}"),
            Self::FolderList { id, key, old, new } => {
                let (added, removed) = added_removed(old, new);
                let added = (!added.is_empty()).then_some(added);
                let removed = (!removed.is_empty()).then_some(removed);
                match *key {
                    "devices" => both(
                        added.map(|names| format!("Add {} to {id}", join(&names))),
                        removed.map(|names| format!("Remove {} from {id}", join(&names))),
                    ),
                    "groups" => both(
                        added.map(|names| format!("Add {} to {id}", groups_phrase(&names))),
                        removed.map(|names| format!("Remove {} from {id}", groups_phrase(&names))),
                    ),
                    _ => {
                        let role = key.replace('_', "-");
                        both(
                            added.map(|names| format!("Make {} {role} in {id}", join(&names))),
                            removed.map(|names| {
                                format!("Make {} no longer {role} in {id}", join(&names))
                            }),
                        )
                    }
                }
            }
            Self::Approvals { new, .. } => {
                format!("Require {new} approval{}", if *new == 1 { "" } else { "s" })
            }
            Self::MinVersion { old, new } => {
                let verb = if new > old { "Raise" } else { "Lower" };
                format!("{verb} min_version to {new}")
            }
            Self::AbsenceLimit { new, .. } => {
                format!(
                    "Set the absence limit to {new} day{}",
                    if *new == 1 { "" } else { "s" }
                )
            }
            Self::PolicyAdded { name } => format!("Add policy {name}"),
            Self::PolicyChanged { name } => format!("Change policy {name}"),
            Self::PolicyRemoved { name } => format!("Remove policy {name}"),
            Self::AdminCertRevoked { name } => format!("Revoke {name}'s admin certificate"),
            Self::Other { kind } => {
                let mut chars = kind.chars();
                chars.next().map_or_else(String::new, |first| {
                    first.to_uppercase().chain(chars).collect()
                })
            }
        }
    }
}

/// Names in `new` but not `old`, and in `old` but not `new`.
fn added_removed<'a>(old: &'a [String], new: &'a [String]) -> (Vec<&'a String>, Vec<&'a String>) {
    (
        new.iter().filter(|name| !old.contains(name)).collect(),
        old.iter().filter(|name| !new.contains(name)).collect(),
    )
}

/// "group a" or "groups a and b".
fn groups_phrase(names: &[&String]) -> String {
    let plural = if names.len() == 1 { "" } else { "s" };
    format!("group{plural} {}", join(names))
}

/// "a", "a and b", "a, b and c".
fn join(names: &[impl AsRef<str>]) -> String {
    let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
    match names.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Two clauses as one sentence, the second starting lower-case.
fn both(first: Option<String>, second: Option<String>) -> String {
    match (first, second) {
        (Some(first), Some(second)) => {
            let mut chars = second.chars();
            let lowered: String = chars
                .next()
                .map(|c| c.to_lowercase().chain(chars).collect())
                .unwrap_or_default();
            format!("{first} and {lowered}")
        }
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => String::new(),
    }
}

/// One line per change from `old` to `new`, as `cluster diff` prints them.
pub fn diff(old: &ClusterSpec, new: &ClusterSpec) -> Vec<String> {
    changes(old, new).iter().map(SpecChange::line).collect()
}

/// The changes from `old` to `new`, in the order `cluster diff` prints them.
pub fn changes(old: &ClusterSpec, new: &ClusterSpec) -> Vec<SpecChange> {
    let mut out = Vec::new();
    let old_devices = by_name(&old.devices, |device| &device.name);
    let new_devices = by_name(&new.devices, |device| &device.name);
    for (name, device) in &new_devices {
        match old_devices.get(name) {
            None => out.push(SpecChange::DeviceAdded {
                name: (*name).to_owned(),
                fingerprint: fingerprint_text(&device.fingerprint),
            }),
            Some(before) => device_changes(&mut out, before, device),
        }
    }
    for name in old_devices
        .keys()
        .filter(|name| !new_devices.contains_key(*name))
    {
        out.push(SpecChange::DeviceRemoved {
            name: (*name).to_owned(),
        });
    }
    for admin in new
        .admins
        .iter()
        .filter(|admin| !old.admins.contains(admin))
    {
        out.push(SpecChange::AdminAdded {
            name: admin.clone(),
        });
    }
    for admin in old
        .admins
        .iter()
        .filter(|admin| !new.admins.contains(admin))
    {
        out.push(SpecChange::AdminRemoved {
            name: admin.clone(),
        });
    }
    let old_folders = by_name(&old.folders, |folder| &folder.id);
    let new_folders = by_name(&new.folders, |folder| &folder.id);
    for (id, folder) in &new_folders {
        match old_folders.get(id) {
            None => out.push(SpecChange::FolderAdded {
                folder: (*folder).clone(),
            }),
            Some(before) => folder_changes(&mut out, before, folder),
        }
    }
    for id in old_folders
        .keys()
        .filter(|id| !new_folders.contains_key(*id))
    {
        out.push(SpecChange::FolderRemoved {
            id: (*id).to_owned(),
        });
    }
    if old.approvals != new.approvals {
        out.push(SpecChange::Approvals {
            old: old.approvals,
            new: new.approvals,
        });
    }
    if old.min_version != new.min_version {
        out.push(SpecChange::MinVersion {
            old: old.min_version,
            new: new.min_version,
        });
    }
    if old.absence_limit_days != new.absence_limit_days {
        out.push(SpecChange::AbsenceLimit {
            old: old.absence_limit_days,
            new: new.absence_limit_days,
        });
    }
    let old_policies = by_name(&old.policies, |policy| &policy.name);
    let new_policies = by_name(&new.policies, |policy| &policy.name);
    for (name, policy) in &new_policies {
        let name = (*name).to_owned();
        match old_policies.get(name.as_str()) {
            None => out.push(SpecChange::PolicyAdded { name }),
            Some(before) if before.source != policy.source => {
                out.push(SpecChange::PolicyChanged { name });
            }
            Some(_) => {}
        }
    }
    for name in old_policies
        .keys()
        .filter(|name| !new_policies.contains_key(*name))
    {
        out.push(SpecChange::PolicyRemoved {
            name: (*name).to_owned(),
        });
    }
    out
}

fn by_name<T>(items: &[T], name: impl Fn(&T) -> &String) -> BTreeMap<&str, &T> {
    items
        .iter()
        .map(|item| (name(item).as_str(), item))
        .collect()
}

fn device_changes(out: &mut Vec<SpecChange>, before: &DeviceEntry, after: &DeviceEntry) {
    let name = &after.name;
    if before.fingerprint != after.fingerprint {
        out.push(SpecChange::DeviceFingerprint {
            name: name.clone(),
            old: fingerprint_text(&before.fingerprint),
            new: fingerprint_text(&after.fingerprint),
        });
    }
    if before.endpoint_id != after.endpoint_id {
        out.push(SpecChange::DeviceEndpoint {
            name: name.clone(),
            old: hex(&before.endpoint_id),
            new: hex(&after.endpoint_id),
        });
    }
    if before.groups != after.groups {
        out.push(SpecChange::DeviceGroups {
            name: name.clone(),
            old: before.groups.clone(),
            new: after.groups.clone(),
        });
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

fn folder_changes(out: &mut Vec<SpecChange>, before: &FolderEntry, after: &FolderEntry) {
    for ((key, old), (_, new)) in folder_lists(before).into_iter().zip(folder_lists(after)) {
        if old != new {
            out.push(SpecChange::FolderList {
                id: after.id.clone(),
                key,
                old: old.to_vec(),
                new: new.to_vec(),
            });
        }
    }
}

/// A proposal's change as [`diff`] lines against the head spec it builds on.
pub fn proposal_changes(head: &ClusterSpec, body: &EntryBody) -> Vec<String> {
    proposal_change_list(head, body)
        .iter()
        .map(SpecChange::line)
        .collect()
}

/// A proposal's changes against the head spec it builds on.
pub fn proposal_change_list(head: &ClusterSpec, body: &EntryBody) -> Vec<SpecChange> {
    match body {
        EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. } => changes(head, spec),
        EntryBody::AdminRevoke { device } => {
            let name = head
                .devices
                .iter()
                .find(|entry| entry.fingerprint == *device)
                .map_or_else(|| fingerprint_text(device), |entry| entry.name.clone());
            vec![SpecChange::AdminCertRevoked { name }]
        }
        other => vec![SpecChange::Other { kind: other.kind() }],
    }
}

#[cfg(test)]
mod tests;
