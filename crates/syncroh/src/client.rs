// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Talking to the daemon over the local API.

use anyhow::{Result, bail};
use syncroh_node::api::{self, ClientError, Command, EventStream, Reply};

use crate::paths::Paths;

/// Sends `command` and returns the daemon's answer; a refusal becomes the error.
pub fn request(paths: &Paths, command: Command) -> Result<Reply> {
    Ok(api::call(&paths.socket, command)?)
}

/// Subscribes to the daemon's change events.
pub fn subscribe(paths: &Paths) -> Result<EventStream> {
    Ok(api::subscribe(&paths.socket)?)
}

/// Like [`request`], but tells the caller when no daemon runs, or none can at that socket
/// path.
pub fn try_request(paths: &Paths, command: Command) -> Result<Option<Reply>> {
    match api::call(&paths.socket, command) {
        Ok(reply) => Ok(Some(reply)),
        Err(ClientError::NotRunning { .. } | ClientError::UnusableSocketPath { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn unexpected(reply: Reply) -> anyhow::Error {
    anyhow::anyhow!("the daemon sent an unexpected answer: {reply:?}")
}

/// For commands whose answer is only success.
pub fn expect_done(reply: Reply) -> Result<()> {
    match reply {
        Reply::Done => Ok(()),
        other => bail!(unexpected(other)),
    }
}
