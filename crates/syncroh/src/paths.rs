// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where syncroh keeps its files, from the command line's `--config`, `--state-dir`,
//! `--socket` and `--system`; the defaults are in [`syncroh_node::paths`].

use std::path::PathBuf;

use anyhow::{Result, bail};
use syncroh_node::paths::{self, Given};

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
        if cfg!(windows) && options.system {
            bail!(
                "--system is not supported on Windows yet; run the daemon for your own user, for \
                 example with `syncroh service install`"
            );
        }
        let paths = paths::Paths::resolve(&Given {
            config: options.config.clone(),
            state_dir: options.state_dir.clone(),
            socket: options.socket.clone(),
            system: options.system,
        })?;
        Ok(Paths {
            config: paths.config,
            config_given: options.config.is_some(),
            state_dir: paths.state_dir,
            socket: paths.socket,
        })
    }
}
