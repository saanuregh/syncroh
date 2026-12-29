// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app on a computer, for its tests: a phone on Wi-Fi whose user allows everything, with its
//! files below the directory in the variable `SYNCROH_PHONE`.

use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use syncroh_phone::phone::{Allowed, Conditions, Status, System};
use syncroh_phone::{KeyVault, NetworkKind, VaultError};
use tokio::sync::watch;

use crate::platform::Permission;

struct Computer {
    dir: PathBuf,
    conditions: watch::Sender<Conditions>,
}

fn dir() -> Option<PathBuf> {
    env::var_os("SYNCROH_PHONE").map(PathBuf::from)
}

pub(super) fn start() -> Result<Arc<dyn System>, String> {
    Ok(Arc::new(Computer {
        dir: dir().ok_or("set SYNCROH_PHONE to a directory for the phone's files")?,
        conditions: watch::Sender::new(Conditions {
            network_id: Some(1),
            network: NetworkKind::Wifi,
            ..Conditions::UNKNOWN
        }),
    }))
}

impl System for Computer {
    fn home(&self) -> PathBuf {
        self.dir.join("app")
    }
    fn phone_name(&self) -> String {
        "phone".to_owned()
    }
    fn vault(&self) -> Arc<dyn KeyVault> {
        Arc::new(Vault(self.dir.join("device-key")))
    }
    fn folder_base(&self) -> Option<PathBuf> {
        None
    }
    fn watch_files(&self) -> bool {
        true
    }
    fn suspends(&self) -> bool {
        false
    }
    fn allowed(&self) -> Allowed {
        Allowed {
            files: true,
            notifications: true,
            local_network: true,
            battery: true,
        }
    }
    fn conditions(&self) -> watch::Receiver<Conditions> {
        self.conditions.subscribe()
    }
    fn hear_local_network(&self, _on: bool) {}
    fn keep_awake(&self, _on: bool) {}
    fn run_in_background(&self, _on: bool) {}
    fn show_status(&self, _status: &Status) {}
    fn needs_you(&self, _title: &str, _text: &str) {}
    fn nothing_needs_you(&self) {}
}

struct Vault(PathBuf);

impl KeyVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        match fs::read(&self.0) {
            Ok(secret) => Ok(Some(secret)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(VaultError(error.to_string())),
        }
    }

    fn store(&self, secret: &[u8]) -> Result<(), VaultError> {
        fs::write(&self.0, secret).map_err(|error| VaultError(error.to_string()))
    }
}

pub(crate) async fn allow(_permission: Permission) -> bool {
    true
}

pub(crate) fn prepare(_open: fn(&str)) {}
pub(crate) fn open_battery_limits() {}
pub(crate) fn never_fill_in() {}
pub(crate) fn web_page_opened() {}
pub(crate) fn web_page_closed() {}

pub(crate) const CAN_CHOOSE_FOLDER: bool = true;

pub(crate) async fn to_the_end<T>(work: impl Future<Output = T>) -> T {
    work.await
}

pub(crate) fn files_at(folder: &str) -> PathBuf {
    PathBuf::from(folder)
}

pub(crate) fn folder_for(id: &str) -> String {
    let files = dir().unwrap_or_default().join("files");
    files.join(id).to_string_lossy().into_owned()
}

pub(crate) fn refusal(path: &str) -> Option<String> {
    (!path.starts_with('/')).then(|| "Write the whole path.".to_owned())
}

pub(crate) fn short_path(path: &str) -> &str {
    path
}

pub(crate) async fn choose_folder() -> Result<Option<String>, String> {
    Err("There is no folder picker here; type the path.".to_owned())
}

pub(crate) async fn save_log() -> Result<bool, String> {
    Err("There is nowhere to save it here".to_owned())
}
