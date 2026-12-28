// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The client side of the local API: one call to the daemon and its errors. Connecting, and
//! checking who serves the other end, is in one file per platform.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::io;
use std::path::{Path, PathBuf};

use super::{
    API_VERSION, ApiError, Command, Event, Reply, Request, Response, read_frame, write_frame,
};
use crate::files::UserId;

#[cfg(windows)]
pub use windows::daemon_process;
#[cfg(windows)]
use {std::fs::File as Stream, windows::connect};
#[cfg(unix)]
use {std::os::unix::net::UnixStream as Stream, unix::connect};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("no syncroh daemon answers at {path}; start it with `syncroh run`")]
    NotRunning {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The path is too long for a Unix socket address (`SUN_LEN`), so no daemon can listen
    /// there.
    #[error(
        "the socket path {path} is too long for a Unix socket (at most {max} bytes); choose a \
         shorter --socket",
        max = super::MAX_SOCKET_PATH_BYTES
    )]
    UnusableSocketPath {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("talking to the daemon at {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("refusing the socket at {path}: it is served by user {server}, not this user ({own})")]
    WrongServer {
        path: PathBuf,
        server: UserId,
        own: UserId,
    },
    #[error("{0}")]
    Daemon(ApiError),
}

/// Sends one command to the daemon at `socket` and waits for its answer.
pub fn call(socket: &Path, command: Command) -> Result<Reply, ClientError> {
    let mut stream = connect(socket)?;
    exchange(&mut stream, socket, command)
}

/// The events after a [`Command::Subscribe`]; dropping it closes the connection.
#[derive(Debug)]
pub struct EventStream {
    stream: Stream,
    path: PathBuf,
}

/// Subscribes to the daemon's change events at `socket`.
pub fn subscribe(socket: &Path) -> Result<EventStream, ClientError> {
    let mut stream = connect(socket)?;
    match exchange(&mut stream, socket, Command::Subscribe)? {
        Reply::Subscribed => Ok(EventStream {
            stream,
            path: socket.to_owned(),
        }),
        other => Err(ClientError::Daemon(ApiError::new(format!(
            "expected Subscribed, got {other:?}"
        )))),
    }
}

impl EventStream {
    /// Waits for the next event; `None` once the daemon closed the connection.
    pub fn next_event(&mut self) -> Result<Option<Event>, ClientError> {
        let response: Response = match read_frame(&mut self.stream) {
            Ok(response) => response,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(source) => {
                return Err(ClientError::Io {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        match response.map_err(ClientError::Daemon)? {
            Reply::Event(event) => Ok(Some(event)),
            other => Err(ClientError::Daemon(ApiError::new(format!(
                "expected an event, got {other:?}"
            )))),
        }
    }
}

/// Sends one request on `stream` and reads its answer.
fn exchange(stream: &mut Stream, socket: &Path, command: Command) -> Result<Reply, ClientError> {
    let io_error = |source| ClientError::Io {
        path: socket.to_owned(),
        source,
    };
    let request = Request {
        api: API_VERSION,
        command,
    };
    let written = write_frame(stream, &request);
    drop(request);
    // A daemon that refuses the connection answers before reading the request and closes it,
    // so a failed write may still leave its refusal to read.
    let response: Response = match (written, read_frame(stream)) {
        (_, Ok(response)) => response,
        (Err(error), Err(_)) | (Ok(()), Err(error)) => return Err(io_error(error)),
    };
    response.map_err(ClientError::Daemon)
}
