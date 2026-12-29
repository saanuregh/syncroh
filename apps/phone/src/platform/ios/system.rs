// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the engine needs from iOS.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use objc2::MainThreadMarker;
use objc2_foundation::{NSNumber, NSString, NSURL, NSURLIsExcludedFromBackupKey};
use objc2_ui_kit::UIDevice;
use syncroh_phone::KeyVault;
use syncroh_phone::phone::{Allowed, Conditions, Status, System};
use tokio::sync::watch;

use super::folders::{container, documents};
use super::vault::{Vault, forget_old_key};
use super::{conditions, notifications, permissions, turns};

/// Read once on the main thread, the only one that may.
static NAME: OnceLock<String> = OnceLock::new();

pub(super) fn read_name(main: MainThreadMarker) {
    NAME.get_or_init(|| UIDevice::currentDevice(main).name().to_string());
}

struct Ios {
    home: PathBuf,
}

pub(crate) fn start() -> Result<Arc<dyn System>, String> {
    let home = container().join("Library/Application Support/syncroh");
    let installed_now = !home
        .try_exists()
        .map_err(|error| format!("cannot look for the app's directory: {error}"))?;
    if installed_now {
        forget_old_key()?;
    }
    fs::create_dir_all(&home)
        .map_err(|error| format!("cannot create the app's directory: {error}"))?;
    leave_out_of_backups(&home)?;
    Ok(Arc::new(Ios { home }))
}

/// A backup has no device key, so an index from one would belong to no device.
fn leave_out_of_backups(dir: &Path) -> Result<(), String> {
    let url = NSURL::fileURLWithPath(&NSString::from_str(&dir.to_string_lossy()));
    // SAFETY: this key takes a number that is true or false.
    unsafe {
        url.setResourceValue_forKey_error(
            Some(&NSNumber::new_bool(true)),
            NSURLIsExcludedFromBackupKey,
        )
    }
    .map_err(|error| format!("cannot keep the index out of backups: {error}"))
}

impl System for Ios {
    fn home(&self) -> PathBuf {
        self.home.clone()
    }

    fn phone_name(&self) -> String {
        NAME.get().cloned().unwrap_or_default()
    }

    fn vault(&self) -> Arc<dyn KeyVault> {
        Arc::new(Vault)
    }

    fn folder_base(&self) -> Option<PathBuf> {
        Some(documents())
    }

    /// It would take a file descriptor for each directory, and iOS gives few.
    fn watch_files(&self) -> bool {
        false
    }

    fn suspends(&self) -> bool {
        true
    }

    fn allowed(&self) -> Allowed {
        permissions::allowed()
    }

    fn conditions(&self) -> watch::Receiver<Conditions> {
        conditions::subscribe()
    }

    /// Apple must approve an app that listens to multicast; the engine does without.
    fn hear_local_network(&self, _on: bool) {}

    /// A turn does that.
    fn keep_awake(&self, _on: bool) {}

    fn run_in_background(&self, on: bool) {
        turns::ask(on);
    }

    /// iOS has no place for the state of an app that is not open.
    fn show_status(&self, _status: &Status) {}

    fn needs_you(&self, title: &str, text: &str) {
        notifications::needs_you(title, text);
    }

    fn nothing_needs_you(&self) {
        notifications::nothing_needs_you();
    }
}
