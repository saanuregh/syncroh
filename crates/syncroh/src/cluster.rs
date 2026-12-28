// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `cluster diff|apply|export|status|snapshot` and the offline `config check`.
//!
//! `diff` compares a spec directory with the log head's spec and writes the head into the
//! directory's `base`; `apply` sends the spec, and the daemon refuses it unless `base` is still
//! the head (decision 50). An apply that adds an admin needs the recovery words (decision 54).
//! With `approvals` above 1, a change that needs more approvals than this admin's becomes a
//! proposal (`proposals.rs`), unless the recovery words sign it. While cluster changes are
//! frozen (a fork, or a refused late entry), `apply` merges this device's head with the other
//! branch, two branches at a time; `diff` names the head it merges with. `snapshot` signs the
//! daemon's snapshot of the log head with the root key rebuilt from the recovery words, as
//! `root rotate` does, so the daemon prunes the entries before it.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use syncroh_node::api::{Command, Reply, fingerprint_text};
use syncroh_node::config::Config;
use syncroh_node::spec_rules;
use syncroh_node::syncroh_core::crypto::{Fingerprint, SigningKey};
use syncroh_node::syncroh_core::log::{Entry, EntryBody, LogHash};
use syncroh_node::syncroh_core::policy::{Severity, validate_policies};
use syncroh_node::syncroh_core::spec::{CLUSTER_FILE, ClusterSpec};

use crate::cli::{ClusterCommand, ConfigCommand};
use crate::client::{request, unexpected};
use crate::commands::applied;
use crate::paths::Paths;
use crate::{spec_dir, words};

pub fn cluster(paths: &Paths, command: ClusterCommand) -> Result<()> {
    match command {
        ClusterCommand::Diff { dir, rebase } => diff(paths, &dir, rebase),
        ClusterCommand::Apply { dir, words_file } => apply(paths, &dir, words_file.as_deref()),
        ClusterCommand::Export { dir, force } => {
            let head = head_spec(paths)?;
            spec_dir::export(&dir, &head, force)?;
            out!(
                "exported the spec at {} to {}",
                base_text(&head),
                dir.display()
            );
            Ok(())
        }
        ClusterCommand::Status => status(paths),
        ClusterCommand::Proposals => crate::proposals::list(paths),
        ClusterCommand::Approve { id } => crate::proposals::approve(paths, &id),
        ClusterCommand::Snapshot { words_file } => snapshot(paths, words_file.as_deref()),
    }
}

fn snapshot(paths: &Paths, words_file: Option<&Path>) -> Result<()> {
    let plan = request(paths, Command::PrepareSnapshot)?;
    let Reply::SnapshotPlan {
        entry: mut snapshot,
        root,
    } = plan
    else {
        return Err(unexpected(plan));
    };
    out!(
        "the recovery words will sign a snapshot of log head {}; the entries before it are \
         pruned on every device",
        snapshot.parent
    );
    let seed = words::recovery_seed(words_file, "taking a log snapshot")?;
    let key = SigningKey::from_seed(&seed, "root")?;
    drop(seed);
    if fingerprint_text(&key.public().fingerprint()) != root {
        bail!(
            "these recovery words are not the cluster's current root {root}; nothing was changed"
        );
    }
    snapshot.sign(&key)?;
    drop(key);
    match request(paths, Command::Snapshot { entry: snapshot })? {
        Reply::Snapshotted { head, archived } => {
            out!(
                "snapshot {head} appended; {archived} log entr{} archived (`syncroh store \
                 vacuum` deletes them)",
                if archived == 1 { "y" } else { "ies" }
            );
            Ok(())
        }
        other => Err(unexpected(other)),
    }
}

/// The log head's spec, with `base` set to the head.
pub fn head_spec(paths: &Paths) -> Result<ClusterSpec> {
    spec_at(paths, None)
}

/// The spec at log entry `at`, or at the head, with `base` set to that entry.
fn spec_at(paths: &Paths, at: Option<LogHash>) -> Result<ClusterSpec> {
    match request(paths, Command::ClusterExport { at })? {
        Reply::Spec(spec) => Ok(spec),
        other => Err(unexpected(other)),
    }
}

fn base_text(spec: &ClusterSpec) -> String {
    spec.base.map(|base| base.to_string()).unwrap_or_default()
}

/// Shows what applying `dir` would change and records the head as its base. A spec exported
/// before later changes would undo them; then the base stays, so `apply` refuses, unless
/// `rebase` says the undo is meant.
fn diff(paths: &Paths, dir: &Path, rebase: bool) -> Result<()> {
    let head = head_spec(paths)?;
    let spec = spec_dir::parse(dir)?;
    let head_hash = head
        .base
        .context("the daemon sent a spec without its head")?;
    if let Some(other) = merge_target(paths)? {
        out!(
            "note: cluster changes are frozen; applying will merge this device's head with \
             conflicting head {other}"
        );
    }
    let mut undone = Vec::new();
    if let Some(base) = spec.base.filter(|base| *base != head_hash) {
        out!("note: the spec was based on {base}; comparing with the current head");
        let base_spec = spec_at(paths, Some(base))?;
        undone = spec_dir::undone(&base_spec, &head, &spec);
    }
    let changes = spec_dir::diff(&head, &spec);
    if changes.is_empty() {
        out!("no changes");
    }
    for line in &changes {
        out!("{line}");
    }
    if !undone.is_empty() && !rebase {
        out!(
            "warning: these changes were made after the spec was exported, and applying it \
             undoes them:"
        );
        for line in &undone {
            out!("  {line}");
        }
        bail!(
            "base not updated; export the spec again and redo your edits, or run `syncroh \
             cluster diff --rebase {}` to undo them on purpose",
            dir.display()
        );
    }
    if spec.base != Some(head_hash) {
        spec_dir::set_base(dir, head_hash)?;
        out!("base set to {head_hash}");
    }
    Ok(())
}

fn apply(paths: &Paths, dir: &Path, words_file: Option<&Path>) -> Result<()> {
    let spec = spec_dir::parse(dir)?;
    if spec.base.is_none() {
        bail!(
            "{} has no base log head; run `syncroh cluster diff {}` first",
            dir.display(),
            dir.display()
        );
    }
    let head = head_spec(paths)?;
    if spec_dir::diff(&head, &spec).is_empty() && merge_target(paths)?.is_none() {
        out!("no changes; nothing to apply");
        return Ok(());
    }
    submit(paths, &head, spec, words_file)
}

/// The head an apply merges with while cluster changes are frozen, if any.
fn merge_target(paths: &Paths) -> Result<Option<String>> {
    match request(paths, Command::ClusterStatus)? {
        Reply::ClusterStatus(status) => Ok(status.merge_with),
        other => Err(unexpected(other)),
    }
}

/// Shows the changes from `head` to `spec`, then applies it. One that adds admins needs the
/// recovery words (decision 54): the daemon names what the root must sign, this process checks
/// that it is exactly the certificates the spec calls for and shows them, and only then asks
/// for the words; the root key is rebuilt, used and wiped here, and only the signed entries go
/// to the daemon.
pub fn submit(
    paths: &Paths,
    head: &ClusterSpec,
    spec: ClusterSpec,
    words_file: Option<&Path>,
) -> Result<()> {
    let changes = spec_dir::diff(head, &spec);
    for line in &changes {
        out!("{line}");
    }
    let new_admins = new_admins(head, &spec);
    let root_signs_spec = head.approvals > 1 && words_file.is_some();
    if new_admins.is_empty() && !root_signs_spec {
        let command = Command::ClusterApply {
            spec,
            root_signed: Vec::new(),
        };
        applied(request(paths, command)?)?;
        return Ok(());
    }
    let plan = request(paths, Command::PrepareAdminApply { spec: spec.clone() })?;
    let Reply::AdminPlan {
        head: parent,
        root,
        certificates,
        sign_spec_as_root,
    } = plan
    else {
        return Err(unexpected(plan));
    };
    let certified = check_plan(&spec, &new_admins, parent, &certificates)?;
    out!("the recovery words will sign, on log head {parent}:");
    for (name, fingerprint) in &certified {
        out!(
            "  admin certificate for {name} {}",
            fingerprint_text(fingerprint)
        );
    }
    let sign_spec_as_root = sign_spec_as_root || head.approvals > 1;
    if sign_spec_as_root {
        let reason = if head.approvals > 1 {
            format!("in place of {} admin approvals", head.approvals)
        } else {
            "since this device is not an admin".to_owned()
        };
        out!("  the spec update itself, with every change listed above, {reason}");
    }
    let names: Vec<&str> = new_admins.iter().map(|(name, _)| name.as_str()).collect();
    let why = if names.is_empty() {
        "applying the change without other admins' approvals".to_owned()
    } else {
        format!("adding admin {}", names.join(", "))
    };
    let seed = words::recovery_seed(words_file, &why)?;
    let key = SigningKey::from_seed(&seed, "root")?;
    drop(seed);
    if fingerprint_text(&key.public().fingerprint()) != root {
        bail!("these recovery words are not this cluster's root; nothing was changed");
    }
    let mut parent = parent;
    let mut root_signed = Vec::new();
    for body in certificates {
        let mut entry = Entry::new(parent, body);
        entry.sign(&key)?;
        parent = entry.hash()?;
        root_signed.push(entry);
    }
    let mut spec = spec;
    if sign_spec_as_root {
        let mut signed = spec.clone();
        signed.base = Some(parent);
        let body = EntryBody::SpecUpdate { spec: signed };
        let mut entry = Entry::with_approvals(parent, head.approvals, body);
        // The daemon compares the spec it applies with the signed one, whose min_version
        // `with_approvals` may have raised.
        if let EntryBody::SpecUpdate { spec: signed } = &entry.body {
            spec.min_version = signed.min_version;
        }
        entry.sign(&key)?;
        root_signed.push(entry);
    }
    drop(key);
    applied(request(paths, Command::ClusterApply { spec, root_signed })?)?;
    Ok(())
}

/// Checks a daemon's plan before the root signs anything: it builds on the spec's base, and
/// holds one admin certificate for each new admin and nothing else, each with a key that
/// matches the device. Returns the certified (name, fingerprint) pairs in plan order.
fn check_plan(
    spec: &ClusterSpec,
    new_admins: &[(String, Fingerprint)],
    head: LogHash,
    certificates: &[EntryBody],
) -> Result<Vec<(String, Fingerprint)>> {
    let refuse =
        |why: String| anyhow!("refusing the daemon's signing plan: {why}; nothing was signed");
    if spec.base != Some(head) {
        return Err(refuse(format!(
            "it builds on {head}, but the spec's base is {}",
            base_text(spec)
        )));
    }
    let mut certified = Vec::new();
    for body in certificates {
        let EntryBody::AdminCert { device, key } = body else {
            return Err(refuse(format!("it holds a {} entry", body.kind())));
        };
        if key.fingerprint() != *device {
            return Err(refuse(format!(
                "the certificate for {} carries another device's key",
                fingerprint_text(device)
            )));
        }
        let Some((name, _)) = new_admins.iter().find(|(_, fp)| fp == device) else {
            return Err(refuse(format!(
                "it certifies {}, which the spec does not add as an admin",
                fingerprint_text(device)
            )));
        };
        if certified.iter().any(|(_, fp)| fp == device) {
            return Err(refuse(format!("it certifies {name} twice")));
        }
        certified.push((name.clone(), *device));
    }
    if let Some((name, _)) = new_admins
        .iter()
        .find(|(_, fp)| !certified.iter().any(|(_, done)| done == fp))
    {
        return Err(refuse(format!("it holds no certificate for {name}")));
    }
    Ok(certified)
}

/// Admins in `spec` whose key is not an admin at the head, so they need a root-signed
/// certificate, with their fingerprints.
fn new_admins(head: &ClusterSpec, spec: &ClusterSpec) -> Vec<(String, Fingerprint)> {
    let certified: BTreeSet<_> = head
        .admins
        .iter()
        .filter_map(|name| head.device(name).map(|device| device.fingerprint))
        .collect();
    spec.admins
        .iter()
        .filter_map(|name| Some((name.clone(), spec.device(name)?.fingerprint)))
        .filter(|(_, fingerprint)| !certified.contains(fingerprint))
        .collect()
}

fn status(paths: &Paths) -> Result<()> {
    let Reply::ClusterStatus(status) = request(paths, Command::ClusterStatus)? else {
        bail!("the daemon sent an unexpected answer to cluster status");
    };
    out!(
        "cluster {} head {} entries={}",
        status.cluster_name,
        status.head,
        status.entries
    );
    out!(
        "devices={} folders={} admins={}",
        status.devices.len(),
        status.folders,
        status.admins.join(",")
    );
    for device in &status.devices {
        let version = match device.heads.as_slice() {
            [] => "unknown".to_owned(),
            heads if heads.first() == Some(&status.head) => "current".to_owned(),
            heads => heads.join(","),
        };
        let mut flags = Vec::new();
        if device.this_device {
            flags.push("this");
        }
        if device.connected {
            flags.push("connected");
        }
        out!("device {:<16} {version} {}", device.name, flags.join(","));
    }
    for other in &status.other_heads {
        out!("conflicting head {other}: cluster changes are frozen until a merge is applied");
    }
    Ok(())
}

/// Checks `syncroh.toml` and, when given, a spec directory, without a daemon. Prints one line
/// per finding and fails when any is an error. With a spec directory and no syncroh.toml at
/// the default path (as in CI, checking a spec repository), only the spec is checked.
pub fn config(paths: &Paths, command: ConfigCommand) -> Result<()> {
    let ConfigCommand::Check { spec_dir: dir } = command;
    let config = match (&dir, paths.config_given, paths.config.exists()) {
        (Some(_), false, false) => {
            out!(
                "{}: not found, so only the spec is checked",
                paths.config.display()
            );
            None
        }
        _ => Some(Config::load(&paths.config)?),
    };
    if let Some(config) = &config {
        out!(
            "{}: ok, device {}, {} folder(s)",
            paths.config.display(),
            config.device.name,
            config.folders.len()
        );
    }
    let Some(dir) = dir else {
        return Ok(());
    };
    let spec = spec_dir::parse(&dir)?;
    let mut policy_errors = 0;
    for diagnostic in validate_policies(&spec) {
        let severity = match diagnostic.severity {
            Severity::Error => {
                policy_errors += 1;
                "error"
            }
            Severity::Warning => "warning",
        };
        let location = match (diagnostic.line, diagnostic.column) {
            (Some(line), Some(column)) => format!(":{line}:{column}"),
            (Some(line), None) => format!(":{line}"),
            _ => String::new(),
        };
        out!(
            "{}{location}: {severity}: {}",
            dir.join(&diagnostic.file).display(),
            diagnostic.message
        );
    }
    let mut other_errors = 0;
    if let Some(problem) = spec_rules::missing_admin(&spec) {
        other_errors += 1;
        out!("{}: error: {problem}", dir.join(CLUSTER_FILE).display());
    }
    if spec.approvals as usize > spec.admins.len() {
        out!(
            "{}: warning: approvals = {} but the spec names {} admin(s); until there are that \
             many, only the recovery words can make changes that need every approval",
            dir.join(CLUSTER_FILE).display(),
            spec.approvals,
            spec.admins.len()
        );
    }
    if let Some(config) = &config
        && spec.device(&config.device.name).is_none()
    {
        out!(
            "warning: the spec lists no device named {:?}, this device's name",
            config.device.name
        );
    }
    if policy_errors + other_errors > 0 {
        bail!(
            "{} has {policy_errors} policy error(s) and {other_errors} other error(s)",
            dir.display()
        );
    }
    out!(
        "{}: ok, {} device(s), {} folder(s), {} policy file(s)",
        dir.display(),
        spec.devices.len(),
        spec.folders.len(),
        spec.policies.len()
    );
    Ok(())
}
