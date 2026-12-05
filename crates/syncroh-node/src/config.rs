// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh.toml`: this device's own settings (decisions 19, 24, 25, 26).
//!
//! Parsing is strict: an unknown field is an error, so a typo never silently falls back to a
//! default. The file names secret files (`key_file`, `relay_token_file`) and never holds a
//! secret value.
//!
//! A config that is read-only, such as one generated into the Nix store, is managed
//! declaratively: [`add_folder`] and [`remove_folder`] refuse to edit it
//! ([`ConfigError::Managed`]). Read-only means no write permission bit is set, or this process
//! may not write the file (a read-only mount answers `EROFS` even to root). Edits to an
//! unmanaged file go through `toml_edit`, so comments and layout survive, and replace the file
//! atomically.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use iroh::RelayUrl;
#[cfg(unix)]
use rustix::fs::{Access, access};
use serde::Deserialize;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::guard::GuardSettings;
use syncroh_core::spec::parse_fingerprint;
use toml_edit::{ArrayOfTables, DocumentMut, InlineTable, Item, Table, value};

use crate::transport::Relays;

pub const DEFAULT_TRASH_DAYS: u32 = 30;
pub const DEFAULT_MTIME_TOLERANCE_S: u64 = 2;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path} is not a valid syncroh.toml")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("{path}: {message}")]
    Invalid { path: PathBuf, message: String },
    #[error("{path}: this config is managed declaratively; change it at its source")]
    Managed { path: PathBuf },
    #[error("{path} cannot be edited")]
    Edit {
        path: PathBuf,
        #[source]
        source: Box<toml_edit::TomlError>,
    },
    #[error("writing {path}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path} already lists folder {id:?}")]
    FolderExists { path: PathBuf, id: String },
    #[error("{path} lists no folder {id:?}")]
    FolderMissing { path: PathBuf, id: String },
}

/// A parsed and validated `syncroh.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub device: DeviceConfig,
    /// `cluster.root`: the pinned root key fingerprint the membership log must verify from.
    pub cluster_root: Fingerprint,
    pub network: NetworkSettings,
    pub folders: Vec<FolderConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceConfig {
    pub name: String,
    /// A file holding the device seed, for secret managers (decision 26); without it the seed
    /// lives in the state directory.
    pub key_file: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkSettings {
    pub relays: Relays,
    pub relay_token_file: Option<PathBuf>,
    pub local_discovery: bool,
    /// 0 picks a free port.
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderConfig {
    pub id: String,
    pub path: PathBuf,
    pub ignore: Vec<String>,
    pub trash_days: u32,
    pub mtime_tolerance_s: u64,
    pub delete_guard: GuardSettings,
}

impl FolderConfig {
    /// A folder with every setting at its default.
    pub fn new(id: impl Into<String>, path: impl Into<PathBuf>) -> FolderConfig {
        FolderConfig {
            id: id.into(),
            path: path.into(),
            ignore: Vec::new(),
            trash_days: DEFAULT_TRASH_DAYS,
            mtime_tolerance_s: DEFAULT_MTIME_TOLERANCE_S,
            delete_guard: GuardSettings::default(),
        }
    }

    pub fn mtime_tolerance_ns(&self) -> i64 {
        i64::try_from(self.mtime_tolerance_s.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX)
    }
}

impl Config {
    /// Reads and validates the file at `path`.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Config::parse(&text, path)
    }

    /// Parses `text`; `path` only names the file in errors.
    pub fn parse(text: &str, path: &Path) -> Result<Config, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source: Box::new(source),
        })?;
        raw.validate(path)
    }

    pub fn folder(&self, id: &str) -> Option<&FolderConfig> {
        self.folders.iter().find(|folder| folder.id == id)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    device: RawDevice,
    cluster: RawCluster,
    #[serde(default)]
    network: RawNetwork,
    #[serde(default, rename = "folder")]
    folders: Vec<RawFolder>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDevice {
    name: String,
    key_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCluster {
    root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    #[serde(default = "default_relays")]
    relays: RawRelays,
    relay_token_file: Option<PathBuf>,
    #[serde(default = "default_true")]
    local_discovery: bool,
    #[serde(default)]
    port: u16,
}

impl Default for RawNetwork {
    fn default() -> RawNetwork {
        RawNetwork {
            relays: default_relays(),
            relay_token_file: None,
            local_discovery: true,
            port: 0,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawRelays {
    Name(String),
    Urls(Vec<String>),
}

fn default_relays() -> RawRelays {
    RawRelays::Name("n0".to_owned())
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFolder {
    id: String,
    path: PathBuf,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default = "default_trash_days")]
    trash_days: u32,
    #[serde(default = "default_mtime_tolerance")]
    mtime_tolerance_s: u64,
    #[serde(default)]
    delete_guard: RawGuard,
}

fn default_trash_days() -> u32 {
    DEFAULT_TRASH_DAYS
}

fn default_mtime_tolerance() -> u64 {
    DEFAULT_MTIME_TOLERANCE_S
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuard {
    #[serde(default = "default_guard_percent")]
    percent: u8,
    #[serde(default = "default_guard_min_files")]
    min_files: u64,
    #[serde(default = "default_guard_window")]
    window_s: u64,
}

impl Default for RawGuard {
    fn default() -> RawGuard {
        RawGuard {
            percent: default_guard_percent(),
            min_files: default_guard_min_files(),
            window_s: default_guard_window(),
        }
    }
}

fn default_guard_percent() -> u8 {
    GuardSettings::default().percent
}

fn default_guard_min_files() -> u64 {
    GuardSettings::default().min_files
}

fn default_guard_window() -> u64 {
    GuardSettings::default().window.as_secs()
}

impl RawConfig {
    fn validate(self, path: &Path) -> Result<Config, ConfigError> {
        let invalid = |message: String| ConfigError::Invalid {
            path: path.to_owned(),
            message,
        };
        if self.device.name.trim().is_empty() {
            return Err(invalid("device.name is empty".to_owned()));
        }
        let cluster_root = parse_fingerprint(&self.cluster.root)
            .map_err(|error| invalid(format!("cluster.root: {error}")))?;
        let relays = match self.network.relays {
            RawRelays::Name(name) if name == "n0" => Relays::N0,
            RawRelays::Name(name) => {
                return Err(invalid(format!(
                    "network.relays: {name:?} is neither \"n0\" nor a list of relay URLs"
                )));
            }
            RawRelays::Urls(urls) if urls.is_empty() => {
                return Err(invalid(
                    "network.relays: list at least one relay URL, or use \"n0\"".to_owned(),
                ));
            }
            RawRelays::Urls(urls) => Relays::Urls(
                urls.iter()
                    .map(|url| {
                        url.parse::<RelayUrl>()
                            .map_err(|error| invalid(format!("network.relays: {url:?}: {error}")))
                    })
                    .collect::<Result<_, _>>()?,
            ),
        };
        let mut ids = BTreeSet::new();
        let mut roots = BTreeSet::new();
        let mut folders = Vec::with_capacity(self.folders.len());
        for folder in self.folders {
            if !valid_folder_id(&folder.id) {
                return Err(invalid(format!(
                    "folder id {:?} must be 1 to 64 characters of A-Z, a-z, 0-9, '.', '_' or '-'",
                    folder.id
                )));
            }
            if !ids.insert(folder.id.clone()) {
                return Err(invalid(format!("folder {:?} is listed twice", folder.id)));
            }
            if !folder.path.is_absolute() {
                return Err(invalid(format!(
                    "folder {:?}: path {} is not absolute",
                    folder.id,
                    folder.path.display()
                )));
            }
            if !roots.insert(folder.path.clone()) {
                return Err(invalid(format!(
                    "folder {:?}: path {} is used by another folder",
                    folder.id,
                    folder.path.display()
                )));
            }
            let guard = folder.delete_guard;
            if !(1..=100).contains(&guard.percent) {
                return Err(invalid(format!(
                    "folder {:?}: delete_guard.percent must be 1 to 100",
                    folder.id
                )));
            }
            folders.push(FolderConfig {
                id: folder.id,
                path: folder.path,
                ignore: folder.ignore,
                trash_days: folder.trash_days,
                mtime_tolerance_s: folder.mtime_tolerance_s,
                delete_guard: GuardSettings {
                    percent: guard.percent,
                    min_files: guard.min_files,
                    window: Duration::from_secs(guard.window_s),
                },
            });
        }
        Ok(Config {
            device: DeviceConfig {
                name: self.device.name,
                key_file: self.device.key_file,
            },
            cluster_root,
            network: NetworkSettings {
                relays,
                relay_token_file: self.network.relay_token_file,
                local_discovery: self.network.local_discovery,
                port: self.network.port,
            },
            folders,
        })
    }
}

/// The cluster spec's rule for folder ids, so every id the spec can share is configurable.
fn valid_folder_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether the file is managed declaratively: no write bit is set, or this process may not
/// write it (decision 26).
pub fn is_managed(path: &Path) -> Result<bool, ConfigError> {
    let meta = fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    #[cfg(unix)]
    let managed = meta.permissions().mode() & 0o222 == 0 || access(path, Access::WRITE_OK).is_err();
    #[cfg(not(unix))]
    let managed = meta.permissions().readonly();
    Ok(managed)
}

/// Appends a `[[folder]]` table. Settings at their defaults are left out.
pub fn add_folder(path: &Path, folder: &FolderConfig) -> Result<(), ConfigError> {
    prepare_add_folder(path, folder)?.commit()
}

/// Checks that `folder` can be added (the config is not managed, the id and path are free and
/// valid) and returns the edited file, written only by [`PreparedEdit::commit`].
pub fn prepare_add_folder(path: &Path, folder: &FolderConfig) -> Result<PreparedEdit, ConfigError> {
    let Some(folder_path) = folder.path.to_str() else {
        return Err(ConfigError::Invalid {
            path: path.to_owned(),
            message: format!(
                "folder {:?}: path {} is not valid UTF-8, which syncroh.toml cannot hold",
                folder.id,
                folder.path.display()
            ),
        });
    };
    prepare(path, |doc| {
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
pub fn remove_folder(path: &Path, id: &str) -> Result<(), ConfigError> {
    prepare(path, |doc| {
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

enum EditRefusal {
    NotFolderList,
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
}

impl PreparedEdit {
    /// Replaces the file atomically, refusing if it became managed meanwhile.
    pub fn commit(self) -> Result<(), ConfigError> {
        if is_managed(&self.path)? {
            return Err(ConfigError::Managed { path: self.path });
        }
        replace_file(&self.path, self.text.as_bytes())
    }
}

/// Reads, edits and validates the result as a [`Config`].
fn prepare(
    path: &Path,
    change: impl FnOnce(&mut DocumentMut) -> Result<(), EditRefusal>,
) -> Result<PreparedEdit, ConfigError> {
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
    Config::parse(&edited, path)?;
    Ok(PreparedEdit {
        path: path.to_owned(),
        text: edited,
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
