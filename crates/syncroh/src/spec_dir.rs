// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cluster spec directories (decision 26): reading one, writing one out, recording the base
//! log head in `cluster.toml` (decision 50), and describing what changes between two specs.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use syncroh_node::spec_text::quote;
pub use syncroh_node::spec_text::{diff, render};
use syncroh_node::syncroh_core::log::LogHash;
use syncroh_node::syncroh_core::spec::{
    CLUSTER_FILE, ClusterSpec, POLICY_SUFFIX, SpecFile, SpecFiles, parse_spec_dir,
};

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

/// The lines of going from `head` to `spec` that turn changes made since `base` back to how
/// they were at `base`: what applying a spec exported at `base` would undo.
pub fn undone(base: &ClusterSpec, head: &ClusterSpec, spec: &ClusterSpec) -> Vec<String> {
    let back_to_base = diff(head, base);
    diff(head, spec)
        .into_iter()
        .filter(|line| back_to_base.contains(line))
        .collect()
}
