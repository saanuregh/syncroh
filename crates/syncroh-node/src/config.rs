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
//! declaratively: [`prepare_add_folder`], [`remove_folder`], [`prepare_cluster_root`] and
//! [`prepare_rotated_root`] refuse to edit it
//! ([`ConfigError::Managed`]). Read-only means no write permission bit is set, or this process
//! may not write the file (a read-only mount answers `EROFS` even to root). Edits to an
//! unmanaged file go through `toml_edit`, so comments and layout survive, and replace the file
//! atomically.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use iroh::{EndpointAddr, EndpointId, RelayUrl};
#[cfg(unix)]
use rustix::fs::{Access, access};
use serde::Deserialize;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::guard::GuardSettings;
use syncroh_core::spec::parse_fingerprint;

use crate::transport::Relays;

mod edit;
mod ui;

pub use edit::{
    PreparedEdit, prepare_add_folder, prepare_cluster_root, prepare_joined_cluster,
    prepare_new_config, prepare_rotated_root, remove_folder,
};
pub use ui::{DEFAULT_UI_ADDRESS, UiSettings};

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
    #[error("{path} already pins cluster root sha384:{root}")]
    RootExists { path: PathBuf, root: Fingerprint },
}

/// A parsed and validated `syncroh.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub device: DeviceConfig,
    /// `cluster.root`: the pinned root key fingerprint the membership log must verify from.
    /// `None` on a device in no cluster yet, which only joins one (`syncroh device join`).
    pub cluster_root: Option<Fingerprint>,
    /// `cluster.id` when set: the cluster's genesis root fingerprint, which never changes.
    /// Hellos and batch signatures bind it. A device that holds a log takes the ID from the
    /// log's genesis and refuses to start when this disagrees; before enrollment
    /// [`Config::cluster_id`] falls back to `cluster.root`, so it is needed only to enroll a
    /// device pinned to a rotated root.
    pub cluster_id: Option<Fingerprint>,
    pub network: NetworkSettings,
    pub folders: Vec<FolderConfig>,
    pub ui: UiSettings,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceConfig {
    pub name: String,
    /// A file holding the device seed, for secret managers (decision 26); without it the seed
    /// lives where `key_backend` puts it.
    pub key_file: Option<PathBuf>,
    /// `key_backend`: where the device seed is kept.
    pub key_backend: KeySource,
}

/// The `device.key_backend` setting (decisions 25, 48).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeySource {
    /// `device.key_file` when set; else the backend the index store records; else, at first
    /// start, the OS keychain when one is available, or `device.key` in the state directory.
    #[default]
    Auto,
    /// `device.key_file`, or `device.key` in the state directory when it is unset.
    File,
    /// The OS keychain (macOS Keychain, Secret Service on Linux); an error when there is none.
    Keychain,
    /// A TPM2-sealed systemd credential named `device-key`, which syncroh never creates.
    Tpm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkSettings {
    pub relays: Relays,
    pub relay_token_file: Option<PathBuf>,
    pub local_discovery: bool,
    /// 0 picks a free port.
    pub port: u16,
    /// `[network.addresses]`: fixed direct addresses of other devices by EndpointId, for
    /// networks without relays or mDNS.
    pub addresses: Vec<EndpointAddr>,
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

    /// The cluster ID before this device holds a log: `cluster.id`, or else `cluster.root`.
    pub fn cluster_id(&self) -> Option<Fingerprint> {
        self.cluster_id.or(self.cluster_root)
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
    #[serde(default)]
    cluster: RawCluster,
    #[serde(default)]
    network: RawNetwork,
    #[serde(default, rename = "folder")]
    folders: Vec<RawFolder>,
    #[serde(default)]
    ui: ui::RawUi,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDevice {
    name: String,
    key_file: Option<PathBuf>,
    #[serde(default)]
    key_backend: KeySource,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCluster {
    root: Option<String>,
    id: Option<String>,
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
    #[serde(default)]
    addresses: BTreeMap<String, Vec<String>>,
}

impl Default for RawNetwork {
    fn default() -> RawNetwork {
        RawNetwork {
            relays: default_relays(),
            relay_token_file: None,
            local_discovery: true,
            port: 0,
            addresses: BTreeMap::new(),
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
        if self.device.key_backend == KeySource::Tpm && self.device.key_file.is_some() {
            return Err(invalid(
                "device.key_file cannot be set with key_backend = \"tpm\", which reads the \
                 sealed credential device-key"
                    .to_owned(),
            ));
        }
        if self.device.key_backend == KeySource::Keychain && self.device.key_file.is_some() {
            return Err(invalid(
                "device.key_file cannot be set with key_backend = \"keychain\", which keeps the \
                 device key in the OS keychain"
                    .to_owned(),
            ));
        }
        let cluster_root = match &self.cluster.root {
            Some(root) => Some(
                parse_fingerprint(root)
                    .map_err(|error| invalid(format!("cluster.root: {error}")))?,
            ),
            None => None,
        };
        let cluster_id = match &self.cluster.id {
            Some(id) => Some(
                parse_fingerprint(id).map_err(|error| invalid(format!("cluster.id: {error}")))?,
            ),
            None => None,
        };
        if cluster_id.is_some() && cluster_root.is_none() {
            return Err(invalid(
                "cluster.id is set without cluster.root; set both, or neither on a device that \
                 joins a cluster with `syncroh device join`"
                    .to_owned(),
            ));
        }
        let relays = match self.network.relays {
            RawRelays::Name(name) if name == "n0" => Relays::N0,
            RawRelays::Name(name) if name == "none" => Relays::Disabled,
            RawRelays::Name(name) => {
                return Err(invalid(format!(
                    "network.relays: {name:?} is neither \"n0\", \"none\" nor a list of relay URLs"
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
        let addresses = self
            .network
            .addresses
            .iter()
            .map(|(id, addrs)| parse_address(id, addrs).map_err(&invalid))
            .collect::<Result<_, _>>()?;
        let ui = self.ui.validate().map_err(&invalid)?;
        let mut ids = BTreeSet::new();
        let mut roots: Vec<(String, PathBuf)> = Vec::new();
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
            let root = lexical(&folder.path);
            if let Some((other, _)) = roots
                .iter()
                .find(|(_, path)| path.starts_with(&root) || root.starts_with(path))
            {
                return Err(invalid(format!(
                    "folder {:?}: path {} is, contains or is inside the path of folder {other:?}; \
                     folders may not nest",
                    folder.id,
                    folder.path.display()
                )));
            }
            roots.push((folder.id.clone(), root));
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
                key_backend: self.device.key_backend,
            },
            cluster_root,
            cluster_id,
            network: NetworkSettings {
                relays,
                relay_token_file: self.network.relay_token_file,
                local_discovery: self.network.local_discovery,
                port: self.network.port,
                addresses,
            },
            folders,
            ui,
        })
    }
}

/// One `[network.addresses]` entry: an EndpointId in hex and its `ip:port` addresses.
fn parse_address(id: &str, addrs: &[String]) -> Result<EndpointAddr, String> {
    let endpoint = (id.len() == 64)
        .then(|| id.parse::<EndpointId>().ok())
        .flatten()
        .ok_or_else(|| format!("network.addresses: {id:?} is not an EndpointId (64 hex digits)"))?;
    let addrs = addrs
        .iter()
        .map(|addr| {
            addr.parse::<SocketAddr>()
                .map_err(|_| format!("network.addresses.{id}: {addr:?} is not an ip:port address"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(addrs
        .into_iter()
        .fold(EndpointAddr::new(endpoint), EndpointAddr::with_ip_addr))
}

/// `path` with `.` dropped and each `..` taking off the component before it, without
/// reading the filesystem.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprint_text(byte: &str) -> String {
        format!("sha384:{}", byte.repeat(48))
    }

    fn parse(cluster: &str) -> Result<Config, ConfigError> {
        let text = format!("[device]\nname = \"a\"\n\n[cluster]\n{cluster}");
        Config::parse(&text, Path::new("syncroh.toml"))
    }

    /// An M1 config names only the root; the cluster ID is the root then.
    #[test]
    fn cluster_id_defaults_to_the_root() {
        let (root, id) = (fingerprint_text("ab"), fingerprint_text("cd"));
        let config = parse(&format!("root = {root:?}\n")).unwrap();
        assert_eq!(config.cluster_id, None);
        assert_eq!(config.cluster_id(), config.cluster_root);
        assert_eq!(config.cluster_root, Some(parse_fingerprint(&root).unwrap()));

        let config = parse(&format!("root = {root:?}\nid = {id:?}\n")).unwrap();
        assert_eq!(config.cluster_root, Some(parse_fingerprint(&root).unwrap()));
        assert_eq!(config.cluster_id(), Some(parse_fingerprint(&id).unwrap()));

        let error = parse(&format!("root = {root:?}\nid = \"sha384:12\"\n")).unwrap_err();
        assert!(error.to_string().contains("cluster.id"), "{error}");
    }

    /// A device that is in no cluster yet pins no root; an ID alone is refused.
    #[test]
    fn a_config_may_pin_no_root() {
        let none = Config::parse("[device]\nname = \"a\"\n", Path::new("syncroh.toml")).unwrap();
        assert_eq!((none.cluster_root, none.cluster_id()), (None, None));
        let empty = parse("").unwrap();
        assert_eq!(empty.cluster_root, None);
        let id = fingerprint_text("cd");
        let error = parse(&format!("id = {id:?}\n")).unwrap_err();
        assert!(
            error.to_string().contains("without cluster.root"),
            "{error}"
        );
    }

    /// An M1/M2 config without `key_backend` parses as `auto`; `keychain` keeps no key file.
    #[test]
    fn key_backend_defaults_to_auto() {
        let root = fingerprint_text("ab");
        let device = |extra: &str| {
            let text = format!("[device]\nname = \"a\"\n{extra}\n[cluster]\nroot = {root:?}\n");
            Config::parse(&text, Path::new("syncroh.toml"))
        };
        assert_eq!(device("").unwrap().device.key_backend, KeySource::Auto);
        for (text, source) in [
            ("auto", KeySource::Auto),
            ("file", KeySource::File),
            ("keychain", KeySource::Keychain),
            ("tpm", KeySource::Tpm),
        ] {
            let config = device(&format!("key_backend = {text:?}")).unwrap();
            assert_eq!(config.device.key_backend, source);
        }
        let error = device("key_backend = \"keychain\"\nkey_file = \"/k\"").unwrap_err();
        assert!(error.to_string().contains("OS keychain"), "{error}");
    }
}
