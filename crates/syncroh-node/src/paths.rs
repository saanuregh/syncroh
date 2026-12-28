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
pub use crate::files::create_dir_owner_only;

/// The paths the user gave; the rest keep their defaults.
#[derive(Clone, Debug, Default)]
pub struct Given {
    pub config: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    /// The system service's defaults instead of this user's.
    pub system: bool,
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
