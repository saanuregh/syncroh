// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Connecting to the daemon's named pipe, and refusing one another user made.

use std::fs::File;
use std::io;
use std::path::Path;

use syncroh_windows::pipe::{self, ConnectError, ServerProcess};

use super::ClientError;
use crate::api::pipe_name::pipe_name;

pub(super) fn connect(socket: &Path) -> Result<File, ClientError> {
    let path = socket.to_owned();
    let connected = pipe_name(socket)
        .map_err(ConnectError::Io)
        .and_then(|name| pipe::connect(&name));
    connected.map_err(|error| match error {
        ConnectError::WrongOwner { owner, user } => ClientError::WrongServer {
            path,
            server: owner,
            own: user,
        },
        ConnectError::Io(source) if source.kind() == io::ErrorKind::NotFound => {
            ClientError::NotRunning { path, source }
        }
        ConnectError::Io(source) => ClientError::Io { path, source },
    })
}

/// The process of the daemon at `socket`, to wait for its end after a
/// [`Shutdown`](crate::api::Command::Shutdown).
pub fn daemon_process(socket: &Path) -> Result<ServerProcess, ClientError> {
    ServerProcess::of(&connect(socket)?).map_err(|source| ClientError::Io {
        path: socket.to_owned(),
        source,
    })
}
