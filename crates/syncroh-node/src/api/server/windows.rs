// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The API's named pipe (see [`pipe_name`]). Windows refuses every other user itself, by the
//! pipe's access list, so there is no refusal to send.

use std::io;
use std::path::{Path, PathBuf};

use syncroh_windows::pipe::{ConnectError, NamedPipeServer, PipeListener, connect};

use super::{ServeError, io_error};
use crate::api::StateLock;
use crate::api::pipe_name::pipe_name;

/// The pipe, which exists until this is dropped.
#[derive(Debug)]
pub struct ApiListener {
    pipe: PipeListener,
    path: PathBuf,
}

impl ApiListener {
    /// Creates the pipe that stands for the socket `path`. One that exists is refused: a pipe is
    /// gone with its process, so it is served by a daemon with another state directory, or made
    /// by another user to catch our clients.
    pub async fn bind(path: &Path, _lock: &StateLock) -> Result<ApiListener, ServeError> {
        let name = pipe_name(path).map_err(io_error(path))?;
        let taken = |source| ServeError::PipeTaken {
            path: path.to_owned(),
            source,
        };
        match connect(&name) {
            Ok(_) => return Err(ServeError::AlreadyServing(path.to_owned())),
            Err(ConnectError::WrongOwner { owner, .. }) => {
                return Err(ServeError::PipeOwner {
                    path: path.to_owned(),
                    owner,
                });
            }
            Err(ConnectError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(ConnectError::Io(error)) => return Err(taken(error)),
        }
        // Still fails when someone took the name since.
        let pipe = PipeListener::bind(&name).map_err(|source| match source.kind() {
            io::ErrorKind::PermissionDenied => taken(source),
            _ => io_error(path)(source),
        })?;
        Ok(ApiListener {
            pipe,
            path: path.to_owned(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Waits for the next client. Cancel safe.
    pub(super) async fn accept(&self) -> io::Result<NamedPipeServer> {
        self.pipe.accept().await
    }
}

/// Always `None`: a client that got this far runs as this user.
pub(super) fn refusal(_: &NamedPipeServer) -> io::Result<Option<String>> {
    Ok(None)
}
