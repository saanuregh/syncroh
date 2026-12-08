// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The client side of the local API: one call to the daemon and its errors.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use super::{API_VERSION, Request, Response, read_frame, write_frame};
use super::{ApiError, Command, Event, Reply};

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
        server: u32,
        own: u32,
    },
    #[error("{0}")]
    Daemon(ApiError),
}

/// Sends one command to the daemon at `socket` and waits for its answer.
#[cfg(unix)]
pub fn call(socket: &Path, command: Command) -> Result<Reply, ClientError> {
    let mut stream = connect(socket)?;
    exchange(&mut stream, socket, command)
}

/// The events after a [`Command::Subscribe`]; dropping it closes the connection.
#[derive(Debug)]
pub struct EventStream {
    #[cfg(unix)]
    stream: std::os::unix::net::UnixStream,
    #[cfg(unix)]
    path: PathBuf,
}

/// Subscribes to the daemon's change events at `socket`.
#[cfg(unix)]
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
    #[cfg(unix)]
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

    #[cfg(not(unix))]
    pub fn next_event(&mut self) -> Result<Option<Event>, ClientError> {
        Ok(None)
    }
}

#[cfg(unix)]
fn connect(socket: &Path) -> Result<std::os::unix::net::UnixStream, ClientError> {
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::connect(socket).map_err(|source| match source.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ClientError::NotRunning {
            path: socket.to_owned(),
            source,
        },
        io::ErrorKind::InvalidInput => ClientError::UnusableSocketPath {
            path: socket.to_owned(),
            source,
        },
        _ => ClientError::Io {
            path: socket.to_owned(),
            source,
        },
    })?;
    check_server_uid(&stream, socket)?;
    Ok(stream)
}

/// Sends one request on `stream` and reads its answer.
#[cfg(unix)]
fn exchange(
    stream: &mut std::os::unix::net::UnixStream,
    socket: &Path,
    command: Command,
) -> Result<Reply, ClientError> {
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

/// Refuses a socket served by another user, so a planted socket never receives a request.
/// Linux reports the server's credentials; elsewhere the owner-only socket directory is the
/// only guard.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_server_uid(
    stream: &std::os::unix::net::UnixStream,
    socket: &Path,
) -> Result<(), ClientError> {
    let credentials =
        rustix::net::sockopt::socket_peercred(stream).map_err(|errno| ClientError::Io {
            path: socket.to_owned(),
            source: errno.into(),
        })?;
    let (server, own) = (credentials.uid.as_raw(), crate::files::effective_uid());
    if server != own {
        return Err(ClientError::WrongServer {
            path: socket.to_owned(),
            server,
            own,
        });
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn check_server_uid(_: &std::os::unix::net::UnixStream, _: &Path) -> Result<(), ClientError> {
    Ok(())
}

#[cfg(not(unix))]
pub fn call(socket: &Path, _: Command) -> Result<Reply, ClientError> {
    Err(ClientError::NotRunning {
        path: socket.to_owned(),
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "the local API needs Unix sockets; named pipes come later",
        ),
    })
}

#[cfg(not(unix))]
pub fn subscribe(socket: &Path) -> Result<EventStream, ClientError> {
    // `call` always fails here; there is no stream to build.
    call(socket, Command::Subscribe).and_then(|reply| {
        Err(ClientError::Daemon(ApiError::new(format!(
            "expected Subscribed, got {reply:?}"
        ))))
    })
}
