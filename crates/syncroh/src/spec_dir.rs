// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cluster spec directories (decision 26): reading one, writing one out, recording the base
//! log head in `cluster.toml` (decision 50), and describing what changes between two specs.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use syncroh_node::api::fingerprint_text;
use syncroh_node::syncroh_core::log::LogHash;
use syncroh_node::syncroh_core::spec::{
    CLUSTER_FILE, ClusterSpec, DEFAULT_ABSENCE_LIMIT_DAYS, DeviceEntry, FolderEntry, POLICY_SUFFIX,
    SpecFile, SpecFiles, parse_spec_dir,
};
use syncroh_node::text::hex;

/// The spec directory's `cluster.toml` and `*.cedar` files; anything else is skipped. A spec
/// file that is a symlink or not a regular file is refused, never skipped, so a policy file
/// cannot drop out of the spec unnoticed.
pub fn read(dir: &Path) -> Result<SpecFiles> {
    let mut files = Vec::new();
    let entries = fs::read_dir(dir)
        .with_context(|| format!("reading the spec directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name != CLUSTER_FILE && !name.ends_with(POLICY_SUFFIX) {
            continue;
        }
        let kind = entry
            .file_type()
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if kind.is_symlink() {
            bail!(
                "{} is a symlink; spec files must be regular files in the spec directory",
                entry.path().display()
            );
        }
        if !kind.is_file() {
            bail!("{} is not a regular file", entry.path().display());
        }
        let contents = fs::read_to_string(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        files.push(SpecFile { name, contents });
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(SpecFiles { files })
}

pub fn parse(dir: &Path) -> Result<ClusterSpec> {
    let files = read(dir)?;
    parse_spec_dir(&files).with_context(|| format!("{} is not a valid cluster spec", dir.display()))
}

/// Writes `spec` as `cluster.toml` plus its policy files. Existing files are kept unless
/// `force` is set.
pub fn export(dir: &Path, spec: &ClusterSpec, force: bool) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut files = vec![(CLUSTER_FILE.to_owned(), render(spec))];
    files.extend(
        spec.policies
            .iter()
            .map(|policy| (policy.name.clone(), policy.source.clone())),
    );
    if !force && let Some((name, _)) = files.iter().find(|(name, _)| dir.join(name).exists()) {
        bail!(
            "{} already exists; pass --force to overwrite",
            dir.join(name).display()
        );
    }
    for (name, contents) in files {
        let path = dir.join(&name);
        fs::write(&path, contents).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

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
fn quote(value: &str) -> String {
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

/// Sets the top-level `base` in `cluster.toml` to `head`, keeping every other line, and checks
/// that the result parses with that base.
pub fn set_base(dir: &Path, head: LogHash) -> Result<()> {
    let path = dir.join(CLUSTER_FILE);
    let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let line = format!("base = {}", quote(&head.to_string()));
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let top_level_end = lines
        .iter()
        .position(|line| line.trim_start().starts_with('['))
        .unwrap_or(lines.len());
    let key_of = |line: &str| line.split('=').next().map(|key| key.trim().to_owned());
    match lines[..top_level_end]
        .iter()
        .position(|existing| key_of(existing).as_deref() == Some("base"))
    {
        Some(index) => lines[index] = line,
        None => {
            let after = lines[..top_level_end]
                .iter()
                .position(|existing| key_of(existing).as_deref() == Some("format"))
                .map_or(0, |index| index + 1);
            lines.insert(after, line);
        }
    }
    let mut edited = lines.join("\n");
    edited.push('\n');
    let mut files = read(dir)?;
    for file in &mut files.files {
        if file.name == CLUSTER_FILE {
            file.contents.clone_from(&edited);
        }
    }
    let spec = parse_spec_dir(&files)
        .with_context(|| format!("{} does not parse after setting its base", path.display()))?;
    if spec.base != Some(head) {
        bail!("could not set the base in {}", path.display());
    }
    let temp = dir.join(format!(".{CLUSTER_FILE}.edit"));
    fs::write(&temp, &edited).with_context(|| format!("writing {}", temp.display()))?;
    fs::rename(&temp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// One line per change from `old` to `new`: `+` added, `-` removed, `~` changed.
/// The lines of going from `head` to `spec` that turn changes made since `base` back to how
/// they were at `base`: what applying a spec exported at `base` would undo.
pub fn undone(base: &ClusterSpec, head: &ClusterSpec, spec: &ClusterSpec) -> Vec<String> {
    let back_to_base = diff(head, base);
    diff(head, spec)
        .into_iter()
        .filter(|line| back_to_base.contains(line))
        .collect()
}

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
