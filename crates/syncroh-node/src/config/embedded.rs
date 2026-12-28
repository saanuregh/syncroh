// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `syncroh.toml` of an app that runs the node in its own process (`syncroh-mobile`). The
//! app writes it, since its user never sees the file.

use std::fs;
use std::io;

use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};
use syncroh_core::spec::{ClusterSpec, DeviceEntry};
use toml_edit::{DocumentMut, Item, Table, value};

use super::edit::{EditRefusal, new_file, prepare};
use super::{Config, ConfigError, ConfigFile, KeySource};

/// What the app decides about its `syncroh.toml`.
#[derive(Clone, Debug)]
pub struct EmbeddedConfig {
    /// Names the device in a new file; an existing one keeps its name.
    pub device_name: String,
    /// `network.local_discovery`, which every call sets.
    pub local_discovery: bool,
}

/// Creates the file when it is missing: in no cluster, with the device key in the keychain and
/// the web UI on a free loopback port. In an existing file only `network.local_discovery` is
/// changed. A file that keeps the key anywhere but in the keychain is refused, so the app never
/// writes a plain key file. Returns the config as written.
pub fn write_embedded_config(
    file: &ConfigFile,
    settings: &EmbeddedConfig,
) -> Result<Config, ConfigError> {
    let config = match file.load() {
        Ok(config) => config,
        Err(ConfigError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return create(file, settings);
        }
        Err(error) => return Err(error),
    };
    if config.device.key_backend != KeySource::Keychain {
        return Err(ConfigError::Invalid {
            path: file.path().to_owned(),
            message: "device.key_backend must be \"keychain\" in an app".to_owned(),
        });
    }
    if config.network.local_discovery == settings.local_discovery {
        return Ok(config);
    }
    let edit = prepare(file, |doc| {
        doc.entry("network")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or(EditRefusal::NotNetworkTable)?
            .insert("local_discovery", value(settings.local_discovery));
        Ok(())
    })?;
    let config = edit.config().clone();
    edit.commit()?;
    Ok(config)
}

fn create(file: &ConfigFile, settings: &EmbeddedConfig) -> Result<Config, ConfigError> {
    let path = file.path();
    check_device_name(&settings.device_name).map_err(|message| ConfigError::Invalid {
        path: path.to_owned(),
        message,
    })?;
    let mut doc = DocumentMut::new();
    let mut device = Table::new();
    device["name"] = value(settings.device_name.as_str());
    device["key_backend"] = value("keychain");
    doc["device"] = Item::Table(device);
    let mut network = Table::new();
    network["local_discovery"] = value(settings.local_discovery);
    doc["network"] = Item::Table(network);
    let mut ui = Table::new();
    ui["address"] = value("127.0.0.1:0");
    doc["ui"] = Item::Table(ui);

    // Moved into place whole: a phone may kill the app at any time, and its user could not
    // repair half a file.
    let error = |source| ConfigError::Write {
        path: path.to_owned(),
        source,
    };
    let part = path.with_extension("toml.new");
    match fs::remove_file(&part) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => return Err(error(source)),
        _ => {}
    }
    let edit = new_file(&part, &doc)?;
    let config = edit.config().clone();
    edit.commit()?;
    fs::rename(&part, path).map_err(error)?;
    crate::files::sync_parent(path).map_err(error)?;
    Ok(config)
}

/// Refuses a name the cluster spec could not list, as `syncroh init` does.
fn check_device_name(name: &str) -> Result<(), String> {
    let mut spec = ClusterSpec::empty();
    spec.devices.push(DeviceEntry {
        name: name.to_owned(),
        fingerprint: Fingerprint::from_bytes([0; FINGERPRINT_LEN]),
        endpoint_id: [0; 32],
        groups: Vec::new(),
    });
    spec.validate()
        .map_err(|error| format!("device name {name:?} cannot be used in a cluster: {error}"))
}
