// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The API's Unix socket: mode 0600 in a directory of mode 0700, both this user's, and the check
//! of each client's credentials.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, warn};

use super::{ServeError, io_error};
use crate::api::StateLock;
use crate::files::effective_uid;

/// The bound socket. Dropping it removes the socket file if it is still this one.
#[derive(Debug)]
pub struct ApiListener {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl ApiListener {
    /// Binds `path` with mode 0600 inside a directory of mode 0700 that belongs to this user,
    /// creating the directory if needed. A socket file left by an earlier daemon is replaced;
    /// the state lock proves that daemon is gone, and a socket that still answers is refused.
    pub async fn bind(path: &Path, _lock: &StateLock) -> Result<ApiListener, ServeError> {
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        prepare_socket_dir(dir)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                if UnixStream::connect(path).await.is_ok() {
                    return Err(ServeError::AlreadyServing(path.to_owned()));
                }
                debug!(path = %path.display(), "removing a stale API socket");
                fs::remove_file(path).map_err(io_error(path))?;
            }
            Ok(_) => return Err(ServeError::NotASocket(path.to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(path)(error)),
        }
        let listener = UnixListener::bind(path).map_err(|source| {
            if source.kind() == io::ErrorKind::InvalidInput {
                ServeError::SocketPathTooLong {
                    path: path.to_owned(),
                    source,
                }
            } else {
                io_error(path)(source)
            }
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io_error(path))?;
        let meta = fs::symlink_metadata(path).map_err(io_error(path))?;
        Ok(ApiListener {
            listener,
            path: path.to_owned(),
            identity: (meta.dev(), meta.ino()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Waits for the next client. Cancel safe.
    pub(super) async fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for ApiListener {
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity);
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Why this client is not served; `None` when it runs as this user.
pub(super) fn refusal(stream: &UnixStream) -> io::Result<Option<String>> {
    let uid = stream.peer_cred()?.uid();
    let own = effective_uid();
    if uid == own {
        return Ok(None);
    }
    warn!(uid, "refused an API connection from another user");
    Ok(Some(format!(
        "refused: the daemon serves only user {own}, and this connection is from user {uid}"
    )))
}

/// A missing directory is created with mode 0700. An existing one is never changed: it must
/// belong to this user and be closed to group and others, or the socket is refused, since
/// tightening it could lock others out of a directory such as `$HOME`.
fn prepare_socket_dir(dir: &Path) -> Result<(), ServeError> {
    match fs::metadata(dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(io_error(dir))?;
            // The umask may have cleared bits, never set them; this pins the exact mode.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_error(dir))?;
        }
        Err(error) => return Err(io_error(dir)(error)),
    }
    let meta = fs::metadata(dir).map_err(io_error(dir))?;
    if meta.uid() != effective_uid() {
        return Err(ServeError::WrongOwner {
            path: dir.to_owned(),
            uid: meta.uid(),
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(ServeError::OpenSocketDir {
            path: dir.to_owned(),
            mode,
        });
    }
    Ok(())
}
