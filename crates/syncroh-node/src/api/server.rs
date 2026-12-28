// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The daemon's side of the local API: the accept loop and the requests of a connection. The
//! owner-only socket or named pipe and who may connect to it are in one file per platform.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use super::frames::{read_frame_async, write_frame_async};
use super::{
    API_VERSION, ApiError, Command, Event, MAX_API_FRAME, Reply, Request, Response, handlers,
};
use crate::node::Node;

#[cfg(unix)]
pub use unix::ApiListener;
#[cfg(unix)]
use unix::refusal;
#[cfg(windows)]
pub use windows::ApiListener;
#[cfg(windows)]
use windows::refusal;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("{path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("a syncroh daemon already answers at {0}")]
    AlreadyServing(PathBuf),
    #[cfg(unix)]
    #[error("{0} exists and is not a socket; remove it or choose another socket path")]
    NotASocket(PathBuf),
    #[cfg(unix)]
    #[error("the socket directory {path} belongs to user {uid}, not to this user")]
    WrongOwner { path: PathBuf, uid: u32 },
    #[cfg(unix)]
    #[error(
        "the socket directory {path} is open to other users (mode {mode:o}); make it 0700 \
         (systemd: RuntimeDirectoryMode=0700) or choose another --socket"
    )]
    OpenSocketDir { path: PathBuf, mode: u32 },
    #[cfg(unix)]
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
    #[cfg(windows)]
    #[error("the pipe for the socket path {path} belongs to user {owner}, not to this user")]
    PipeOwner {
        path: PathBuf,
        owner: crate::files::UserId,
    },
    #[cfg(windows)]
    #[error(
        "the pipe for the socket path {path} exists and does not let this user in; choose another \
         --socket"
    )]
    PipeTaken {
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
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    let (node, asked_to_stop) = (node.clone(), asked_to_stop.clone());
                    connections.spawn(async move {
                        let served = match refusal(&stream) {
                            Ok(refusal) => connection(stream, refusal, &node, &asked_to_stop).await,
                            Err(error) => Err(error),
                        };
                        if let Err(error) = served {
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

/// Answers one client's requests until it closes, or sends it the `refusal` instead.
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    refusal: Option<String>,
    node: &Arc<Node>,
    asked_to_stop: &Notify,
) -> io::Result<()> {
    if let Some(refusal) = refusal {
        let refusal: Response = Err(ApiError::new(refusal));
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
