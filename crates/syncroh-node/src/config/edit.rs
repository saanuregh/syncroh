// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Edits to `syncroh.toml` by the CLI: through `toml_edit`, so comments and layout survive,
//! validated as a whole [`Config`] before the file is replaced atomically. A managed file is
//! never edited ([`ConfigError::Managed`]).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use iroh::EndpointAddr;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::guard::GuardSettings;
use syncroh_core::spec::parse_fingerprint;
use toml_edit::{ArrayOfTables, DocumentMut, InlineTable, Item, Table, value};

use super::{
    Config, ConfigError, ConfigFile, DEFAULT_MTIME_TOLERANCE_S, DEFAULT_TRASH_DAYS, FolderConfig,
    is_managed,
};

/// Checks that `folder` can be added as a `[[folder]]` table (the config is not managed, the
/// id and path are free and valid) and returns the edited file, written only by
/// [`PreparedEdit::commit`]. Settings at their defaults are left out.
pub fn prepare_add_folder(
    file: &ConfigFile,
    folder: &FolderConfig,
) -> Result<PreparedEdit, ConfigError> {
    let written = file.written_path(folder)?;
    let Some(folder_path) = written.to_str() else {
        return Err(ConfigError::Invalid {
            path: file.path().to_owned(),
            message: format!(
                "folder {:?}: path {} is not valid UTF-8, which syncroh.toml cannot hold",
                folder.id,
                folder.path.display()
            ),
        });
    };
    prepare(file, |doc| {
        let folders = doc
            .entry("folder")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()));
        let Some(folders) = folders.as_array_of_tables_mut() else {
            return Err(EditRefusal::NotFolderList);
        };
        if folders
            .iter()
            .any(|table| table_id(table) == Some(&folder.id))
        {
            return Err(EditRefusal::Exists(folder.id.clone()));
        }
        folders.push(folder_table(folder, folder_path));
        Ok(())
    })
}

/// Removes the `[[folder]]` table with this id.
pub fn remove_folder(file: &ConfigFile, id: &str) -> Result<(), ConfigError> {
    prepare(file, |doc| {
        let Some(folders) = doc.get_mut("folder").and_then(Item::as_array_of_tables_mut) else {
            return Err(EditRefusal::Missing(id.to_owned()));
        };
        let before = folders.len();
        folders.retain(|table| table_id(table).map(String::as_str) != Some(id));
        if folders.len() == before {
            return Err(EditRefusal::Missing(id.to_owned()));
        }
        if folders.is_empty() {
            doc.remove("folder");
        }
        Ok(())
    })?
    .commit()
}

/// Checks that `cluster.root` and `cluster.id` can be set to `root` in a file that pins no
/// root yet (`syncroh init`, whose root is the genesis root), keeping its comments: the file is
/// not managed, pins no root, names no other cluster ID, and stays valid. Returns the edited
/// file, written only by [`PreparedEdit::commit`].
pub fn prepare_cluster_root(path: &Path, root: &Fingerprint) -> Result<PreparedEdit, ConfigError> {
    prepare(&ConfigFile::new(path, None), |doc| {
        let cluster = doc
            .entry("cluster")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or(EditRefusal::NotClusterTable)?;
        if let Some(existing) = cluster.get("root").and_then(Item::as_str) {
            let pinned = parse_fingerprint(existing).ok();
            return Err(EditRefusal::RootExists(pinned, existing.to_owned()));
        }
        let text = format!("sha384:{root}");
        match cluster.get("id").and_then(Item::as_str) {
            Some(id) if id != text => return Err(EditRefusal::OtherClusterId(id.to_owned())),
            Some(_) => {}
            None => {
                cluster.insert("id", value(&text));
            }
        }
        cluster.insert("root", value(text));
        Ok(())
    })
}

/// Pins the cluster this device just joined (`syncroh device join`), keeping comments: sets
/// `cluster.root`, and `cluster.id` when it differs from the root, in a file that pins no root
/// yet, and lists `inviter`'s IP addresses under `[network.addresses]` (replacing an entry for
/// the same EndpointId), so the device can reach the inviter to enroll without discovery.
/// Returns the edited file, written only by [`PreparedEdit::commit`].
pub fn prepare_joined_cluster(
    file: &ConfigFile,
    root: &Fingerprint,
    cluster_id: &Fingerprint,
    inviter: &EndpointAddr,
) -> Result<PreparedEdit, ConfigError> {
    prepare(file, |doc| {
        let cluster = doc
            .entry("cluster")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or(EditRefusal::NotClusterTable)?;
        if let Some(existing) = cluster.get("root").and_then(Item::as_str) {
            let pinned = parse_fingerprint(existing).ok();
            return Err(EditRefusal::RootExists(pinned, existing.to_owned()));
        }
        let id = format!("sha384:{cluster_id}");
        match cluster.get("id").and_then(Item::as_str) {
            Some(existing) if existing != id => {
                return Err(EditRefusal::OtherClusterId(existing.to_owned()));
            }
            Some(_) => {}
            None if cluster_id != root => {
                cluster.insert("id", value(id));
            }
            None => {}
        }
        cluster.insert("root", value(format!("sha384:{root}")));
        let Some(recorded) = crate::pairing::recorded_inviter_address(inviter) else {
            return Ok(());
        };
        let addresses: toml_edit::Array = recorded.ip_addrs().map(ToString::to_string).collect();
        let network = doc
            .entry("network")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or(EditRefusal::NotNetworkTable)?;
        let listed = network
            .entry("addresses")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or(EditRefusal::NotNetworkTable)?;
        listed.insert(&crate::text::hex(inviter.id.as_bytes()), value(addresses));
        Ok(())
    })
}

/// Re-pins `cluster.root` to `root` after `syncroh root rotate`, keeping comments, and sets
/// `cluster.id` to `cluster_id` unless the file already names it. Returns the edited file,
/// written only by [`PreparedEdit::commit`].
pub fn prepare_rotated_root(
    path: &Path,
    root: &Fingerprint,
    cluster_id: &Fingerprint,
) -> Result<PreparedEdit, ConfigError> {
    prepare(&ConfigFile::new(path, None), |doc| {
        let cluster = doc
            .entry("cluster")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or(EditRefusal::NotClusterTable)?;
        let id = format!("sha384:{cluster_id}");
        match cluster.get("id").and_then(Item::as_str) {
            Some(existing) if existing != id => {
                return Err(EditRefusal::OtherClusterId(existing.to_owned()));
            }
            Some(_) => {}
            None => {
                cluster.insert("id", value(id));
            }
        }
        cluster.insert("root", value(format!("sha384:{root}")));
        Ok(())
    })
}

/// A new `syncroh.toml` naming this device and pinning `root` as root and cluster ID,
/// validated, written only by [`PreparedEdit::commit`], which refuses to replace a file that
/// appeared meanwhile.
pub fn prepare_new_config(
    path: &Path,
    name: &str,
    root: &Fingerprint,
) -> Result<PreparedEdit, ConfigError> {
    let mut doc = DocumentMut::new();
    let mut device = Table::new();
    device
        .decor_mut()
        .set_prefix("# syncroh.toml: this device's settings (see `syncroh config check`).\n");
    device["name"] = value(name);
    doc["device"] = Item::Table(device);
    let mut cluster = Table::new();
    cluster["root"] = value(format!("sha384:{root}"));
    cluster["id"] = value(format!("sha384:{root}"));
    doc["cluster"] = Item::Table(cluster);
    new_file(path, &doc)
}

/// `doc` as a file that must not exist yet, validated.
pub(super) fn new_file(path: &Path, doc: &DocumentMut) -> Result<PreparedEdit, ConfigError> {
    let text = doc.to_string();
    let config = Config::parse(&text, path)?;
    Ok(PreparedEdit {
        path: path.to_owned(),
        text,
        config,
        new_file: true,
    })
}

pub(super) enum EditRefusal {
    NotFolderList,
    NotClusterTable,
    NotNetworkTable,
    RootExists(Option<Fingerprint>, String),
    OtherClusterId(String),
    Exists(String),
    Missing(String),
}

fn table_id(table: &Table) -> Option<&String> {
    match table.get("id")?.as_value()? {
        toml_edit::Value::String(id) => Some(id.value()),
        _ => None,
    }
}

fn folder_table(folder: &FolderConfig, path: &str) -> Table {
    let mut table = Table::new();
    table["id"] = value(folder.id.as_str());
    table["path"] = value(path);
    if !folder.ignore.is_empty() {
        let patterns: toml_edit::Array = folder.ignore.iter().map(String::as_str).collect();
        table["ignore"] = value(patterns);
    }
    if folder.trash_days != DEFAULT_TRASH_DAYS {
        table["trash_days"] = value(i64::from(folder.trash_days));
    }
    if folder.mtime_tolerance_s != DEFAULT_MTIME_TOLERANCE_S {
        table["mtime_tolerance_s"] = value(clamp_i64(folder.mtime_tolerance_s));
    }
    if folder.delete_guard != GuardSettings::default() {
        let guard = folder.delete_guard;
        let mut inline = InlineTable::new();
        inline.insert("percent", i64::from(guard.percent).into());
        inline.insert("min_files", clamp_i64(guard.min_files).into());
        inline.insert("window_s", clamp_i64(guard.window.as_secs()).into());
        table["delete_guard"] = value(inline);
    }
    table
}

fn clamp_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// An edited `syncroh.toml` that validated, not yet written.
#[derive(Debug)]
pub struct PreparedEdit {
    path: PathBuf,
    text: String,
    config: Config,
    /// Create the file, which must not exist, instead of replacing it.
    new_file: bool,
}

impl PreparedEdit {
    /// The config the edited file holds.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Replaces the file atomically, refusing if it became managed meanwhile; a new file is
    /// created, refusing one that exists.
    pub fn commit(self) -> Result<(), ConfigError> {
        if self.new_file {
            return create_file(&self.path, self.text.as_bytes());
        }
        if is_managed(&self.path)? {
            return Err(ConfigError::Managed { path: self.path });
        }
        replace_file(&self.path, self.text.as_bytes())
    }
}

fn create_file(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    let error = |source| ConfigError::Write {
        path: path.to_owned(),
        source,
    };
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(error)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(error)?;
    file.write_all(contents).map_err(error)?;
    file.sync_all().map_err(error)?;
    crate::files::sync_parent(path).map_err(error)
}

/// Reads, edits and validates the result as a [`Config`].
pub(super) fn prepare(
    file: &ConfigFile,
    change: impl FnOnce(&mut DocumentMut) -> Result<(), EditRefusal>,
) -> Result<PreparedEdit, ConfigError> {
    let path = file.path();
    if is_managed(path)? {
        return Err(ConfigError::Managed {
            path: path.to_owned(),
        });
    }
    let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    let mut doc: DocumentMut = text.parse().map_err(|source| ConfigError::Edit {
        path: path.to_owned(),
        source: Box::new(source),
    })?;
    change(&mut doc).map_err(|refusal| match refusal {
        EditRefusal::NotFolderList => ConfigError::Invalid {
            path: path.to_owned(),
            message: "`folder` is not a list of [[folder]] tables".to_owned(),
        },
        EditRefusal::NotClusterTable => ConfigError::Invalid {
            path: path.to_owned(),
            message: "`cluster` is not a table".to_owned(),
        },
        EditRefusal::NotNetworkTable => ConfigError::Invalid {
            path: path.to_owned(),
            message: "`network` or `network.addresses` is not a table".to_owned(),
        },
        EditRefusal::RootExists(Some(root), _) => ConfigError::RootExists {
            path: path.to_owned(),
            root,
        },
        EditRefusal::RootExists(None, text) => ConfigError::Invalid {
            path: path.to_owned(),
            message: format!("cluster.root: {text:?} is not a fingerprint"),
        },
        EditRefusal::OtherClusterId(id) => ConfigError::Invalid {
            path: path.to_owned(),
            message: format!("cluster.id {id:?} names another cluster"),
        },
        EditRefusal::Exists(id) => ConfigError::FolderExists {
            path: path.to_owned(),
            id,
        },
        EditRefusal::Missing(id) => ConfigError::FolderMissing {
            path: path.to_owned(),
            id,
        },
    })?;
    let edited = doc.to_string();
    let config = file.parse(&edited)?;
    Ok(PreparedEdit {
        path: path.to_owned(),
        text: edited,
        config,
        new_file: false,
    })
}

/// Writes beside the real file (following a symlink, so the link stays) with its mode, owner
/// and group, syncs, and renames over it.
fn replace_file(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    let write_error = |path: &Path| {
        let path = path.to_owned();
        move |source| ConfigError::Write { path, source }
    };
    let target = fs::canonicalize(path).map_err(write_error(path))?;
    let original = fs::metadata(&target).map_err(write_error(&target))?;
    let temp = temp_path(&target);
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(contents)?;
        keep_owner(&file, &original)?;
        file.set_permissions(original.permissions())?;
        file.sync_all()?;
        fs::rename(&temp, &target)?;
        crate::files::sync_parent(&target)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written.map_err(write_error(&target))
}

/// Gives the new file the original's owner and group; fails rather than change them.
#[cfg(unix)]
fn keep_owner(file: &fs::File, original: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let created = file.metadata()?;
    if (created.uid(), created.gid()) == (original.uid(), original.gid()) {
        return Ok(());
    }
    std::os::unix::fs::fchown(file, Some(original.uid()), Some(original.gid()))
}

#[cfg(not(unix))]
fn keep_owner(_: &fs::File, _: &fs::Metadata) -> io::Result<()> {
    Ok(())
}

fn temp_path(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    target.with_file_name(format!(".{name}.edit-{}", crate::storage::unique_suffix()))
}
