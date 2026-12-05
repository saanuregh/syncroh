// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where syncroh keeps its files. Each path is `--config`, `--state-dir` or `--socket` when
//! given; otherwise:
//!
//! | | user (default) | `--system` |
//! | --- | --- | --- |
//! | config | `<config dir>/syncroh/syncroh.toml` | `/etc/syncroh/syncroh.toml` |
//! | state | `<local data dir>/syncroh` | `/var/lib/syncroh` |
//! | socket | `$XDG_RUNTIME_DIR/syncroh/api.sock`, else `<state>/api.sock` | `/run/syncroh/api.sock` |
//!
//! The user directories come from `directories`: on Linux `$XDG_CONFIG_HOME` (`~/.config`) and
//! `$XDG_DATA_HOME` (`~/.local/share`). The system paths match systemd's `StateDirectory=` and
//! `RuntimeDirectory=` named `syncroh`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use directories::ProjectDirs;
use syncroh_node::api::SOCKET_FILE_NAME;

use crate::cli::PathOptions;

#[derive(Clone, Debug)]
pub struct Paths {
    pub config: PathBuf,
    /// `--config` was given, rather than the default.
    pub config_given: bool,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
}

impl Paths {
    pub fn resolve(options: &PathOptions) -> Result<Paths> {
        if let (Some(config), Some(state_dir), Some(socket)) =
            (&options.config, &options.state_dir, &options.socket)
        {
            return Ok(Paths {
                config: config.clone(),
                config_given: true,
                state_dir: state_dir.clone(),
                socket: socket.clone(),
            });
        }
        let (config, state_dir, socket) = if options.system {
            let state = PathBuf::from("/var/lib/syncroh");
            let socket = Path::new("/run/syncroh").join(SOCKET_FILE_NAME);
            (
                PathBuf::from("/etc/syncroh/syncroh.toml"),
                state,
                Some(socket),
            )
        } else {
            let dirs = ProjectDirs::from("", "", "syncroh").context(
                "no home directory to put syncroh's files in; pass --config, --state-dir and \
                 --socket",
            )?;
            let socket = dirs.runtime_dir().map(|dir| dir.join(SOCKET_FILE_NAME));
            (
                dirs.config_dir().join("syncroh.toml"),
                dirs.data_local_dir().to_owned(),
                socket,
            )
        };
        let state_dir = options.state_dir.clone().unwrap_or(state_dir);
        let socket = options
            .socket
            .clone()
            .or(socket)
            .unwrap_or_else(|| state_dir.join(SOCKET_FILE_NAME));
        Ok(Paths {
            config: options.config.clone().unwrap_or(config),
            config_given: options.config.is_some(),
            state_dir,
            socket,
        })
    }
}
