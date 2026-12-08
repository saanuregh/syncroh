// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh init`: creates a cluster with this device as its first admin (decisions 10, 26,
//! 29, 49), offline and before the daemon runs.
//!
//! Everything that can be checked is checked before the words are shown or anything is
//! written:
//!
//! 1. The config as it will be: a new file naming the device, or the existing file with
//!    `cluster.root` and `cluster.id` added (comments kept), validated in memory with a
//!    placeholder root. A managed (read-only) file must already pin the root; new words can
//!    never match it.
//! 2. The state directory: its lock, no membership log yet, and the device key, loaded or
//!    created as `syncroh run` would. The first spec is validated with this device in it.
//! 3. The root seed: read from `--words-file`, or generated, shown once on the terminal and
//!    confirmed by typing some words back.
//! 4. The log (Genesis, a root-signed admin certificate for this device, and a root-signed
//!    spec listing it as the only member and admin) goes into the store; the config is written
//!    last.
//!
//! The root seed and key live only in memory and are wiped when `init` returns.

use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, Result, bail};
use syncroh_node::api::fingerprint_text;
#[cfg(unix)]
use syncroh_node::api::lock_state_dir;
use syncroh_node::config::{self, Config, ConfigError, PreparedEdit};
use syncroh_node::keys;
use syncroh_node::node::{STORE_FILE_NAME, create_state_dir};
use syncroh_node::store::Store;
use syncroh_node::syncroh_core::crypto::{
    FINGERPRINT_LEN, Fingerprint, SEED_LEN, Seed, SigningKey,
};
use syncroh_node::syncroh_core::log::{Entry, EntryBody, Log, LogHash};
use syncroh_node::syncroh_core::spec::{ClusterSpec, DeviceEntry};

use crate::paths::Paths;
use crate::words::{self, NewWords};

/// The state-directory lock lives in the unix-only API server, so `init` refuses here before
/// it changes anything. The `File` only stands in for the lock's type.
#[cfg(not(unix))]
fn lock_state_dir(_: &Path) -> Result<fs::File> {
    bail!("syncroh init is not supported on this platform yet")
}

/// What `syncroh.toml` holds before `init`.
enum Current {
    Missing,
    /// Present but pinning no root yet.
    Unrooted,
    Rooted(Box<Config>, Fingerprint),
}

pub fn init(
    paths: &Paths,
    words_file: Option<&Path>,
    name: Option<&str>,
    cluster_name: &str,
) -> Result<()> {
    if words_file.is_none() {
        words::check_terminal(NewWords::Cluster)?;
    }
    let current = read_current(&paths.config)?;
    if let (Current::Rooted(_, root), None) = (&current, words_file) {
        bail!(ConfigError::RootExists {
            path: paths.config.clone(),
            root: *root,
        });
    }
    // Only a new config file takes the name; an existing one keeps its own.
    let new_file_name = match (&current, name) {
        (Current::Missing, Some(name)) => Some(name.to_owned()),
        (Current::Missing, None) => Some(host_name()?),
        _ => None,
    };
    let placeholder = Fingerprint::from_bytes([0; FINGERPRINT_LEN]);
    let planned = plan_config(paths, &current, new_file_name.as_deref(), &placeholder)?;
    let config = match &planned {
        Some(edit) => edit.config().clone(),
        None => Config::load(&paths.config)?,
    };
    if let Some(name) = name
        && config.device.name != name
    {
        bail!(
            "{} names this device {:?}, not {name:?}; drop --name or edit the file",
            paths.config.display(),
            config.device.name
        );
    }

    // Checked with a stand-in key so a refused name never creates a key file or keychain entry.
    let stand_in_key = SigningKey::from_seed(&Seed::from_bytes(&[0; SEED_LEN]), "stand-in")?;
    first_spec(&config.device.name, &stand_in_key, [0; 32], LogHash::ZERO)
        .validate()
        .with_context(|| {
            format!(
                "device name {:?} cannot be used in the cluster spec",
                config.device.name
            )
        })?;

    create_state_dir(&paths.state_dir)?;
    let lock = lock_state_dir(&paths.state_dir)?;
    let store = Store::open(paths.state_dir.join(STORE_FILE_NAME))?;
    if !store.log_entries()?.is_empty() {
        bail!(
            "{} already holds a membership log; this device is in a cluster",
            paths.state_dir.display()
        );
    }
    let device_keys = keys::load(
        &paths.state_dir,
        &config.device,
        &store,
        &keys::Keychain::platform(),
    )?;
    let device_key = device_keys.signing_key()?;
    let endpoint_id = device_keys.endpoint_id()?;

    let seed = match words_file {
        Some(path) => words::read_words_file(path)?,
        None => {
            let seed = Seed::generate()?;
            words::show_and_confirm(&seed, NewWords::Cluster)?;
            seed
        }
    };
    let root = SigningKey::from_seed(&seed, "root")?;
    drop(seed);
    let root_fp = root.public().fingerprint();
    let edit = match &current {
        Current::Rooted(_, root) if *root != root_fp => {
            bail!(ConfigError::RootExists {
                path: paths.config.clone(),
                root: *root,
            });
        }
        Current::Rooted(existing, _) if existing.cluster_id.is_some_and(|id| id != root_fp) => {
            bail!(
                "{} sets cluster.id = \"{}\", but a new cluster's ID is its root; remove \
                 cluster.id there",
                paths.config.display(),
                fingerprint_text(&existing.cluster_id.unwrap_or(root_fp))
            );
        }
        _ => plan_config(paths, &current, new_file_name.as_deref(), &root_fp)?,
    };
    let entries = first_entries(
        &root,
        cluster_name,
        &config.device.name,
        &device_key,
        endpoint_id,
    )?;
    drop(root);
    store.put_log_entries(&entries)?;
    drop(store);
    drop(lock);
    if let Some(edit) = edit {
        edit.commit().with_context(|| {
            format!(
                "the cluster was created, but {} could not be written; set \
                 cluster.root = \"{1}\" and cluster.id = \"{1}\" there by hand",
                paths.config.display(),
                fingerprint_text(&root_fp)
            )
        })?;
    }

    out!("cluster {cluster_name:?} created");
    out!("root {}", fingerprint_text(&root_fp));
    out!(
        "device {} {} (admin, key: {})",
        config.device.name,
        fingerprint_text(&device_key.public().fingerprint()),
        device_keys.backend()
    );
    out!(
        "warning: {} is the only admin; promote a second device (`syncroh admin promote`) \
         so losing this one does not leave only the recovery words",
        config.device.name
    );
    out!("next: start the daemon with `syncroh run`");
    Ok(())
}

fn read_current(path: &Path) -> Result<Current> {
    match Config::load(path) {
        Ok(config) => Ok(match config.cluster_root {
            Some(root) => Current::Rooted(Box::new(config), root),
            None => Current::Unrooted,
        }),
        Err(ConfigError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(Current::Missing)
        }
        // `plan_config` edits and validates a file that does not parse, and refuses it.
        Err(ConfigError::Parse { .. }) => Ok(Current::Unrooted),
        Err(error) => Err(error.into()),
    }
}

/// The config edit that pins `root`, validated but not written; `None` when the file already
/// pins a root. `new_file_name` names the device in a new file.
fn plan_config(
    paths: &Paths,
    current: &Current,
    new_file_name: Option<&str>,
    root: &Fingerprint,
) -> Result<Option<PreparedEdit>> {
    Ok(match (current, new_file_name) {
        (Current::Rooted(..), _) => None,
        (Current::Unrooted, _) => Some(config::prepare_cluster_root(&paths.config, root)?),
        (Current::Missing, Some(name)) => {
            Some(config::prepare_new_config(&paths.config, name, root)?)
        }
        (Current::Missing, None) => unreachable!("a missing config always gets a name"),
    })
}

/// The first spec: this device as the only member and admin, on `base`.
fn first_spec(
    name: &str,
    device: &SigningKey,
    endpoint_id: [u8; 32],
    base: LogHash,
) -> ClusterSpec {
    let mut spec = ClusterSpec::empty();
    spec.base = Some(base);
    spec.devices.push(DeviceEntry {
        name: name.to_owned(),
        fingerprint: device.public().fingerprint(),
        endpoint_id,
        groups: Vec::new(),
    });
    spec.admins.push(name.to_owned());
    spec
}

/// Genesis, this device's admin certificate, and the first spec, all root-signed.
fn first_entries(
    root: &SigningKey,
    cluster_name: &str,
    name: &str,
    device: &SigningKey,
    endpoint_id: [u8; 32],
) -> Result<Vec<Entry>> {
    let mut genesis = Entry::new(
        LogHash::ZERO,
        EntryBody::Genesis {
            root: root.public(),
            cluster_name: cluster_name.to_owned(),
        },
    );
    genesis.sign(root)?;
    let mut log = Log::verify_from_root(&root.public().fingerprint(), &[genesis])?;
    log.append(
        EntryBody::AdminCert {
            device: device.public().fingerprint(),
            key: device.public(),
        },
        root,
    )?;
    log.apply(first_spec(name, device, endpoint_id, log.head()), root)?;
    Ok(log.entries().cloned().collect())
}

/// The host name, kept to the characters a spec device name allows.
fn host_name() -> Result<String> {
    let raw = ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|path| fs::read_to_string(path).ok())
        .unwrap_or_default();
    let name: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if name.is_empty() {
        bail!("cannot tell this device's host name; pass --name");
    }
    Ok(name)
}
