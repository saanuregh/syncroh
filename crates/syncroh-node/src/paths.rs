// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where syncroh keeps its files, for every program that talks to the daemon. Each path is the
//! one the user gave ([`Given`]); otherwise:
//!
//! | | user (default) | system service |
//! | --- | --- | --- |
//! | config | `<config dir>/syncroh/syncroh.toml` | `/etc/syncroh/syncroh.toml` |
//! | state | `<local data dir>/syncroh` | `/var/lib/syncroh` |
//! | socket | `$XDG_RUNTIME_DIR/syncroh/api.sock`, else `<state>/api.sock` | `/run/syncroh/api.sock` |
//!
//! The user directories come from `directories`: on Linux `$XDG_CONFIG_HOME` (`~/.config`) and
//! `$XDG_DATA_HOME` (`~/.local/share`). The system paths match systemd's `StateDirectory=` and
//! `RuntimeDirectory=` named `syncroh`.
//!
//! On Windows the user's files are `config\syncroh.toml` and `data` in `%LOCALAPPDATA%\syncroh`,
//! and not in the roaming profile: folder paths and the device's identity belong to one computer.
//! The socket path only identifies a named pipe there (see [`crate::api`]).

use std::path::{Path, PathBuf};

use directories::ProjectDirs;

use crate::api::SOCKET_FILE_NAME;
pub use crate::files::{create_dir_owner_only, create_owner_only, remove_if_exists};

/// The paths the user gave; the rest keep their defaults.
#[derive(Clone, Debug, Default)]
pub struct Given {
    pub config: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    /// The system service's defaults instead of this user's.
    pub system: bool,
}

impl Given {
    /// The options, besides `--system`, that give another syncroh program the same paths.
    pub fn flags(&self) -> impl Iterator<Item = (&'static str, &Path)> {
        [
            ("--config", &self.config),
            ("--state-dir", &self.state_dir),
            ("--socket", &self.socket),
        ]
        .into_iter()
        .filter_map(|(flag, path)| Some((flag, path.as_deref()?)))
    }
}

pub const NIX_STORE: &str = "/nix/store";
/// The directory name in the paths of [`ShortLived::Translocated`].
const TRANSLOCATED: &str = "AppTranslocation";

/// Why the system cannot start a program from its path at every login.
#[derive(Debug)]
pub enum ShortLived {
    /// This store path names one build; garbage collection deletes it after an upgrade.
    NixStore(PathBuf),
    /// macOS runs a downloaded app that was never moved from a random path, which is gone after
    /// a restart.
    Translocated,
}

/// Whether the path of `program`, with its links followed, will not last.
pub fn short_lived(program: &Path) -> Option<ShortLived> {
    let target = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_owned());
    if target.starts_with(NIX_STORE) {
        return Some(ShortLived::NixStore(target));
    }
    target
        .iter()
        .any(|part| part == TRANSLOCATED)
        .then_some(ShortLived::Translocated)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub config: PathBuf,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
}

#[derive(Debug, thiserror::Error)]
#[error("no home directory to put syncroh's files in; pass --config, --state-dir and --socket")]
pub struct NoHome;

impl Paths {
    /// Needs no home directory when all three paths are given.
    pub fn resolve(given: &Given) -> Result<Paths, NoHome> {
        if let (Some(config), Some(state_dir), Some(socket)) =
            (&given.config, &given.state_dir, &given.socket)
        {
            return Ok(Paths {
                config: config.clone(),
                state_dir: state_dir.clone(),
                socket: socket.clone(),
            });
        }
        let (config, state_dir, socket) = if given.system {
            (
                PathBuf::from("/etc/syncroh/syncroh.toml"),
                PathBuf::from("/var/lib/syncroh"),
                Some(Path::new("/run/syncroh").join(SOCKET_FILE_NAME)),
            )
        } else {
            let dirs = ProjectDirs::from("", "", "syncroh").ok_or(NoHome)?;
            (
                dirs.config_local_dir().join("syncroh.toml"),
                dirs.data_local_dir().to_owned(),
                dirs.runtime_dir().map(|dir| dir.join(SOCKET_FILE_NAME)),
            )
        };
        let state_dir = given.state_dir.clone().unwrap_or(state_dir);
        let socket = given
            .socket
            .clone()
            .or(socket)
            .unwrap_or_else(|| state_dir.join(SOCKET_FILE_NAME));
        Ok(Paths {
            config: given.config.clone().unwrap_or(config),
            state_dir,
            socket,
        })
    }
}
