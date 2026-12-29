// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the user chose in this app. Everything about folders and devices is the engine's.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::error;

use crate::run_conditions::RunSettings;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choices {
    /// Whether syncing goes on in the background.
    pub switched_on: bool,
    pub run: RunSettings,
    /// Whether the user went through the permissions once.
    pub set_up: bool,
    /// Whether this phone was in a cluster when the engine last ran.
    pub joined: bool,
}

impl Default for Choices {
    fn default() -> Choices {
        Choices {
            switched_on: true,
            run: RunSettings::default(),
            set_up: false,
            joined: false,
        }
    }
}

impl Choices {
    /// Whether the app should run without a screen.
    pub fn background(&self) -> bool {
        self.switched_on && self.set_up
    }
}

/// The choices, kept in a file.
pub(crate) struct Settings {
    file: PathBuf,
    current: watch::Sender<Choices>,
    /// Whether the file could not be read. iOS gives none before the phone is unlocked once. What
    /// is in it stays.
    unread: AtomicBool,
}

impl Settings {
    pub(crate) fn open(file: PathBuf) -> Settings {
        let settings = Settings {
            file,
            current: watch::Sender::new(Choices::default()),
            unread: AtomicBool::new(true),
        };
        settings.read_again();
        settings
    }

    /// Reads the file if that has not worked yet.
    pub(crate) fn read_again(&self) {
        if !self.unread.load(Ordering::Relaxed) {
            return;
        }
        match read(&self.file) {
            Ok(choices) => {
                self.current.send_replace(choices);
            }
            Err(error) => {
                error!(%error, "cannot read the app's settings; using the defaults");
                // With other words in it than settings, it is not worth keeping.
                if error.kind() != io::ErrorKind::InvalidData {
                    return;
                }
            }
        }
        self.unread.store(false, Ordering::Relaxed);
    }

    pub(crate) fn watch(&self) -> watch::Receiver<Choices> {
        self.current.subscribe()
    }

    /// Changes the choices. They count at once, also when they cannot be saved.
    pub(crate) fn change(&self, change: impl FnOnce(&mut Choices)) {
        self.read_again();
        self.current.send_if_modified(|current| {
            let mut new = *current;
            change(&mut new);
            if new == *current {
                return false;
            }
            *current = new;
            if self.unread.load(Ordering::Relaxed) {
                return true;
            }
            if let Err(error) = write(&self.file, &new) {
                error!(%error, "cannot save the app's settings");
            }
            true
        });
    }
}

fn read(file: &Path) -> io::Result<Choices> {
    match fs::read_to_string(file) {
        Ok(text) => {
            toml::from_str(&text).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Choices::default()),
        Err(error) => Err(error),
    }
}

/// Replaces the file whole, so that a phone that stops half-way keeps the old one.
fn write(file: &Path, choices: &Choices) -> io::Result<()> {
    let new = file.with_extension("new");
    let mut out = fs::File::create(&new)?;
    let text = toml::to_string(choices).map_err(io::Error::other)?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    fs::rename(new, file)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_file_that_cannot_be_read_yet_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.toml");
        fs::write(&file, "set_up = true\n").unwrap();
        let lock = |mode| fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        lock(0o000);
        let settings = Settings::open(file.clone());
        settings.change(|choices| choices.switched_on = false);
        assert!(!settings.watch().borrow().set_up);
        lock(0o600);
        assert_eq!(fs::read_to_string(&file).unwrap(), "set_up = true\n");
        settings.read_again();
        assert!(settings.watch().borrow().set_up);

        fs::write(&file, "nonsense").unwrap();
        Settings::open(file.clone()).change(|choices| choices.set_up = true);
        assert!(Settings::open(file).watch().borrow().set_up);
    }
}
