// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The daemon's side of the local API: the state-directory lock, the owner-only socket, the
//! peer-credential check, and the accept loop.

use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{FlockOperation, flock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use super::{
    API_VERSION, ApiError, Command, Event, LOCK_FILE_NAME, MAX_API_FRAME, Reply, Request, Response,
    handlers, read_frame_async, write_frame_async,
};
use crate::files::effective_uid;
use crate::node::Node;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("{path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("another syncroh process is using the state directory {0}")]
    StateDirInUse(PathBuf),
    #[error("a syncroh daemon already answers at {0}")]
    AlreadyServing(PathBuf),
    #[error("{0} exists and is not a socket; remove it or choose another socket path")]
    NotASocket(PathBuf),
    #[error("the socket directory {path} belongs to user {uid}, not to this user")]
    WrongOwner { path: PathBuf, uid: u32 },
    #[error(
        "the socket directory {path} is open to other users (mode {mode:o}); make it 0700 \
         (systemd: RuntimeDirectoryMode=0700) or choose another --socket"
    )]
    OpenSocketDir { path: PathBuf, mode: u32 },
    #[error(
        "the socket path {path} is too long for a Unix socket (at most {max} bytes); choose a \
         shorter --socket",
        max = super::MAX_SOCKET_PATH_BYTES
    )]
    SocketPathTooLong {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> ServeError + '_ {
    move |source| ServeError::Io {
        path: path.to_owned(),
        source,
    }
}

/// An exclusive lock on the state directory's `daemon.lock`, held by `syncroh run` and by
/// `syncroh init` while they use the directory. The kernel drops it when the process exits,
/// so a crash never leaves it held.
#[derive(Debug)]
pub struct StateLock {
    _file: fs::File,
}

/// Takes the state directory's lock without waiting. The directory must exist.
pub fn lock_state_dir(state_dir: &Path) -> Result<StateLock, ServeError> {
    let path = state_dir.join(LOCK_FILE_NAME);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(io_error(&path))?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(StateLock { _file: file }),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(ServeError::StateDirInUse(state_dir.to_owned())),
        Err(errno) => Err(io_error(&path)(errno.into())),
    }
}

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

/// Answers API requests until `shutdown` completes or a client asks for [`Command::Shutdown`],
/// then drops every open connection.
pub async fn serve(listener: &ApiListener, node: Arc<Node>, shutdown: impl Future<Output = ()>) {
    let mut connections = JoinSet::new();
    let asked_to_stop = Arc::new(Notify::new());
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            () = asked_to_stop.notified() => {
                info!("a client asked the daemon to stop");
                break;
            }
            accepted = listener.listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let (node, asked_to_stop) = (node.clone(), asked_to_stop.clone());
                    connections.spawn(async move {
                        if let Err(error) = connection(stream, &node, &asked_to_stop).await {
                            debug!(%error, "API connection ended");
                        }
                    });
                }
                Err(error) => warn!(%error, "accepting an API connection"),
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    connections.shutdown().await;
}

async fn connection(
    mut stream: UnixStream,
    node: &Arc<Node>,
    asked_to_stop: &Notify,
) -> io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    let own = effective_uid();
    if uid != own {
        warn!(uid, "refused an API connection from another user");
        let refusal: Response = Err(ApiError::new(format!(
            "refused: the daemon serves only user {own}, and this connection is from user {uid}"
        )));
        return write_frame_async(&mut stream, &refusal).await;
    }
    loop {
        let request: Request = match read_frame_async(&mut stream).await {
            Ok(request) => request,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => {
                let refusal: Response = Err(ApiError::new(format!("bad request: {error}")));
                return write_frame_async(&mut stream, &refusal).await;
            }
        };
        let response = if request.api == API_VERSION {
            if matches!(request.command, Command::Subscribe) {
                return stream_events(stream, node.subscribe()).await;
            }
            if matches!(request.command, Command::Shutdown) {
                let answered = write_frame_async(&mut stream, &Response::Ok(Reply::Done)).await;
                asked_to_stop.notify_one();
                return answered;
            }
            handlers::handle(node, request.command).await
        } else {
            Err(ApiError::new(format!(
                "this daemon speaks API version {API_VERSION}, not {}; use a matching syncroh",
                request.api
            )))
        };
        write_frame_async(&mut stream, &within_limit(response)).await?;
    }
}

/// Answers a subscription: [`Reply::Subscribed`], then each event as it comes, until the client
/// closes or sends anything, or the node stops. A receiver that fell behind sends one
/// [`Event::Lagged`] and goes on with the oldest event it still holds.
async fn stream_events<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    mut events: broadcast::Receiver<Event>,
) -> io::Result<()> {
    let subscribed: Response = Ok(Reply::Subscribed);
    write_frame_async(&mut stream, &subscribed).await?;
    let mut byte = [0u8; 1];
    loop {
        let event = tokio::select! {
            received = events.recv() => match received {
                Ok(event) => event,
                Err(broadcast::error::RecvError::Lagged(_)) => Event::Lagged,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            // A subscriber sends nothing more, so any read result ends the stream.
            _ = stream.read(&mut byte) => return Ok(()),
        };
        let frame: Response = Ok(Reply::Event(event));
        write_frame_async(&mut stream, &frame).await?;
    }
}

/// The answer, or an error naming the limit when it would not fit in one frame, so the client
/// gets a reason rather than a dropped connection. Long lists are paged and stay under it.
fn within_limit(response: Response) -> Response {
    match postcard::experimental::serialized_size(&response) {
        Ok(size) if size <= MAX_API_FRAME => response,
        Ok(size) => Err(ApiError::new(format!(
            "the answer is {size} bytes, over the {MAX_API_FRAME}-byte API message limit"
        ))),
        Err(error) => Err(ApiError::new(format!("encoding the answer: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that stops reading fills the pipe, so the server stops taking events; once it
    /// reads again it gets `Lagged`, then the newest events.
    #[tokio::test]
    async fn stalled_subscriber_gets_lagged_after_it_resumes() {
        let (sender, receiver) = broadcast::channel(crate::node::EVENT_CAPACITY);
        let (mut client, server) = tokio::io::duplex(64);
        let streaming = tokio::spawn(stream_events(server, receiver));
        let first: Response = read_frame_async(&mut client).await.unwrap();
        assert!(matches!(first, Ok(Reply::Subscribed)));

        for _ in 0..crate::node::EVENT_CAPACITY * 3 {
            sender.send(Event::Peers).unwrap();
        }
        sender.send(Event::Cluster).unwrap();

        let mut seen = Vec::new();
        loop {
            let frame: Response = read_frame_async(&mut client).await.unwrap();
            match frame.unwrap() {
                Reply::Event(Event::Cluster) => break,
                Reply::Event(event) => seen.push(event),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(
            seen.iter().filter(|event| **event == Event::Lagged).count(),
            1
        );
        drop(client);
        streaming.await.unwrap().unwrap();
    }
}
