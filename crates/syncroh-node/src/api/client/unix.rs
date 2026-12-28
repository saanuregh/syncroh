// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Connecting to the daemon's Unix socket, and refusing one another user serves.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;

use super::ClientError;

pub(super) fn connect(socket: &Path) -> Result<UnixStream, ClientError> {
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

/// Refuses a socket served by another user, so a planted socket never receives a request.
/// Linux reports the server's credentials; elsewhere the owner-only socket directory is the
/// only guard.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_server_uid(stream: &UnixStream, socket: &Path) -> Result<(), ClientError> {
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

/// rustix has no `getpeereid`, so this borrows tokio's safe `peer_cred` through a duplicate of
/// the socket. The duplicate shares the blocking flag, so it is restored before returning.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn check_server_uid(stream: &UnixStream, socket: &Path) -> Result<(), ClientError> {
    let io_error = |source: io::Error| ClientError::Io {
        path: socket.to_owned(),
        source,
    };
    let server = {
        // A runtime built here cannot be dropped inside another one, so reuse the caller's.
        let own_runtime = match tokio::runtime::Handle::try_current() {
            Ok(_) => None,
            Err(_) => Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()
                    .map_err(io_error)?,
            ),
        };
        let _entered = own_runtime.as_ref().map(tokio::runtime::Runtime::enter);
        let duplicate = stream.try_clone().map_err(io_error)?;
        duplicate.set_nonblocking(true).map_err(io_error)?;
        let peer = tokio::net::UnixStream::from_std(duplicate).and_then(|tokio_stream| {
            let uid = tokio_stream.peer_cred()?.uid();
            tokio_stream.into_std()?.set_nonblocking(false)?;
            Ok(uid)
        });
        if peer.is_err() {
            stream.set_nonblocking(false).map_err(io_error)?;
        }
        peer.map_err(io_error)?
    };
    let own = crate::files::effective_uid();
    if server != own {
        return Err(ClientError::WrongServer {
            path: socket.to_owned(),
            server,
            own,
        });
    }
    Ok(())
}
