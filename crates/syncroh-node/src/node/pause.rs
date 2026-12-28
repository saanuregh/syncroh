// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pausing the whole device (`syncroh pause`).
//!
//! While paused every folder is kept in the status without being opened
//! ([`super::FolderState::DevicePaused`]), so nothing is scanned, fetched, applied or served.
//! Sessions stay up, so changes to the cluster, such as a removed device, still arrive. The
//! choice is kept in the index store rather than `syncroh.toml`, so it survives a restart and
//! works for a managed config. It is unrelated to a folder the delete guard paused.

use tracing::info;

use super::control::Control;
use super::run::Engine;
use super::{Node, NodeError};
use crate::transport::blocking;

impl Node {
    /// Pauses or continues syncing on this device, across restarts too: while paused no folder
    /// is scanned, fetched or served, and changes to the cluster still arrive.
    pub async fn set_paused(&self, paused: bool) -> Result<(), NodeError> {
        self.call(|reply| Control::SetPaused(paused, reply)).await?
    }
}

impl Engine {
    /// Records the choice, then stops every folder once its disk steps in flight finish; each
    /// comes back unopened while paused and running otherwise ([`Engine::start_folder`]).
    pub(super) async fn set_paused(&mut self, paused: bool) -> Result<(), NodeError> {
        if self.paused == paused {
            return Ok(());
        }
        let store = self.store.clone();
        blocking(move || store.set_paused(paused)).await?;
        self.paused = paused;
        info!(paused, "syncing on this device");
        // A folder already stopping keeps its fate: one being removed must not come back.
        let restarts: Vec<_> = self
            .folders
            .values()
            .filter(|runtime| runtime.retiring.is_none())
            .map(|runtime| runtime.config.clone())
            .collect();
        for config in restarts {
            let id = config.id.clone();
            self.retire_folder(&id, Some(config)).await;
        }
        self.events.paused();
        Ok(())
    }

    /// Why a call on `folder`, which does not run, is refused.
    pub(super) fn not_running(&self, folder: String) -> NodeError {
        if self.paused && self.folders.contains_key(&folder) {
            NodeError::Paused
        } else {
            NodeError::NoFolder(folder)
        }
    }
}
