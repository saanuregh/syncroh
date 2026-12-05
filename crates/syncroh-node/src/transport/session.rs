// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One connection's state machine, the same on both sides:
//!
//! 1. Key exchange: refuse unless the handshake negotiated ML-KEM-1024.
//! 2. Membership: the peer's EndpointId must belong to a device in the current spec (and, when
//!    dialing, to the device asked for).
//! 3. Hello: the dialer opens the control stream and sends its hello; the acceptor verifies it
//!    and answers with its own, so it reveals nothing to an unproven peer. Each side checks
//!    the hello key against the spec fingerprint and the transcript signature.
//! 4. Log: heads, then missing entries, verified and stored before anything else
//!    (`log_sync.rs`); then the session is registered, which checks membership again against
//!    the updated spec and replaces an older session with the same device.
//! 5. Ready: index and log messages on the control stream, block requests on their own
//!    streams. New log heads may come at any time; the spec they lead to can end the session.
//!
//! 0-RTT: no protocol step acts on early data because neither side reads before the handshake
//! completes. Dialing awaits the full handshake and never uses `into_0rtt`; accepting awaits
//! `Accepting`, then setup runs. The `is_0rtt` checks on accepted streams are a backstop that a
//! connection set up this way should never trip.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::EndpointId;
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::SignedBatch;
use syncroh_core::planner::{BatchRequest, BlockRequest};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::Instant;
use tracing::warn;

use super::log_sync::{self, Intake, MAX_HEADS};
use super::{MAX_BLOCK_STREAMS, SessionError, SessionEvent, Shared, blocking, close_code};
use crate::protocol::{
    EXPORTER_LABEL, FrameError, Hello, Message, Party, Role, Transcript, read_frame, sign_hello,
    verify_hello, write_frame,
};
use crate::transfer::{self, Fetched, TransferError};

/// Messages the caller queues ([`Session::send_batch`], pushed log heads). Never awaited: a
/// full queue closes the session.
const CONTROL_CAPACITY: usize = 256;
/// Answers this side streams (batches, log entries); their tasks wait for room.
const BULK_CAPACITY: usize = 16;
/// Batches read from the store per page while answering a request.
const BATCH_PAGE: usize = 64;

pub(crate) enum Outgoing {
    Message(Message),
    /// Answered once everything queued before it is written.
    Flush(oneshot::Sender<()>),
}

/// One live connection, shared by the [`Session`] handle, its tasks and the registry.
pub(crate) struct Link {
    pub(crate) id: u64,
    pub(crate) conn: Connection,
    pub(crate) peer: Fingerprint,
    pub(crate) endpoint_id: EndpointId,
    pub(crate) role: Role,
    control: mpsc::Sender<Message>,
    pub(crate) bulk: mpsc::Sender<Outgoing>,
    /// This side sent a batch request and awaits its `BatchesDone`.
    batches_requested: AtomicBool,
    /// This side is answering the peer's batch request.
    serving_batches: AtomicBool,
    /// This side is answering the peer's log request.
    pub(crate) serving_log: AtomicBool,
}

impl Link {
    /// Queues a message without waiting; a full queue closes the connection.
    pub(crate) fn push(&self, message: Message) -> Result<(), SessionError> {
        match self.control.try_send(message) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                close_with(&self.conn, &SessionError::Backlogged);
                Err(SessionError::Backlogged)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SessionError::Closed),
        }
    }

    /// Queues an answer, waiting for room.
    pub(crate) async fn answer(&self, message: Message) -> Result<(), SessionError> {
        self.bulk
            .send(Outgoing::Message(message))
            .await
            .map_err(|_| SessionError::Closed)
    }

    /// Waits until everything queued so far is written to the stream.
    async fn flush(&self) -> Result<(), SessionError> {
        let (done, written) = oneshot::channel();
        self.bulk
            .send(Outgoing::Flush(done))
            .await
            .map_err(|_| SessionError::Closed)?;
        written.await.map_err(|_| SessionError::Closed)
    }
}

/// An authenticated connection to an enrolled device, past the log exchange. The connection
/// lives until either side closes it, the device leaves the spec or a newer session with it
/// replaces this one; dropping the handle does not close it.
pub struct Session {
    shared: Arc<Shared>,
    link: Arc<Link>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.link.peer)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn peer(&self) -> Fingerprint {
        self.link.peer
    }

    /// Queues a batch (`Command::SendBatch`, or a relayed one) without waiting. Refused when
    /// the peer may not read the batch's folder.
    pub fn send_batch(&self, batch: SignedBatch) -> Result<(), SessionError> {
        if !self.shared.may_read(&self.link.peer, &batch.folder) {
            return Err(SessionError::NotPermitted {
                peer: self.link.peer,
                folder: batch.folder,
            });
        }
        self.link.push(Message::Batch(batch))
    }

    /// Asks the peer for batches (`Command::RequestBatches`) without waiting. They arrive as
    /// [`SessionEvent::RemoteBatch`], then one [`SessionEvent::BatchesDone`]; until then a
    /// second request fails with [`SessionError::RequestPending`].
    pub fn request_batches(&self, request: &BatchRequest) -> Result<(), SessionError> {
        if self.link.batches_requested.swap(true, Ordering::AcqRel) {
            return Err(SessionError::RequestPending);
        }
        let pushed = self.link.push(Message::RequestBatches(request.clone()));
        if pushed.is_err() {
            self.link.batches_requested.store(false, Ordering::Release);
        }
        pushed
    }

    /// Fetches content into the `.syncroh/tmp` of the folder registered as `folder_id`
    /// (`Command::RequestBlocks`), resuming from ranges an earlier attempt verified. Emits
    /// [`SessionEvent::BlocksReady`] on success.
    pub async fn request_blocks(
        &self,
        folder_id: &str,
        request: &BlockRequest,
    ) -> Result<Fetched, TransferError> {
        let fetched = transfer::fetch(&self.shared, &self.link.conn, folder_id, request).await?;
        self.shared
            .emit(SessionEvent::BlocksReady {
                folder: folder_id.to_owned(),
                content: request.content,
            })
            .await;
        Ok(fetched)
    }

    pub fn close(&self) {
        self.link
            .conn
            .close(VarInt::from_u32(close_code::NORMAL), b"closed");
    }

    /// Resolves when the connection ends, with the reason.
    pub async fn closed(&self) -> ConnectionError {
        self.link.conn.closed().await
    }
}

/// Runs steps 1 to 4 by `deadline`; on failure closes the connection with the error's code
/// before returning it.
pub(super) async fn establish(
    shared: Arc<Shared>,
    conn: Connection,
    role: Role,
    expected: Option<Fingerprint>,
    deadline: Instant,
) -> Result<Session, SessionError> {
    let setup = tokio::time::timeout_at(deadline, setup(&shared, &conn, role, expected));
    let result = match setup.await {
        Ok(result) => result,
        Err(elapsed) => Err(SessionError::Timeout(elapsed)),
    };
    result.inspect_err(|error| close_with(&conn, error))
}

async fn setup(
    shared: &Arc<Shared>,
    conn: &Connection,
    role: Role,
    expected: Option<Fingerprint>,
) -> Result<Session, SessionError> {
    super::require_device_kx_group(conn)?;
    if role == Role::Acceptor && !shared.enrolled() {
        return super::enroll::accept(shared, conn).await;
    }
    let peer_id = conn.remote_id();
    let peer = shared
        .trust()
        .device_for_endpoint(&peer_id)
        .ok_or(SessionError::NotEnrolled(peer_id))?;
    if let Some(device) = expected
        && device != peer
    {
        return Err(SessionError::WrongEndpoint {
            device,
            found: peer_id,
        });
    }

    let exporter = exporter(conn)?;
    let me = Party {
        endpoint_id: *shared.endpoint.id().as_bytes(),
        device: shared.device,
    };
    let them = Party {
        endpoint_id: *peer_id.as_bytes(),
        device: peer,
    };
    let (dialer, acceptor) = match role {
        Role::Dialer => (me, them),
        Role::Acceptor => (them, me),
    };
    let transcript = Transcript {
        exporter,
        dialer,
        acceptor,
        root: shared.root,
    };
    let hello = sign_hello(&shared.identity, &transcript, role).map_err(SessionError::Sign)?;

    let (mut send, mut recv) = match role {
        Role::Dialer => conn.open_bi().await?,
        Role::Acceptor => accept_stream(conn).await?,
    };
    if role == Role::Dialer {
        write_frame(&mut send, &Message::Hello(hello.clone())).await?;
    }
    let theirs = read_hello(&mut recv).await?;
    verify_hello(&theirs, &transcript, role.other())?;
    if role == Role::Acceptor {
        write_frame(&mut send, &Message::Hello(hello)).await?;
    }

    let link = start_link(shared, conn, peer, role, send);
    log_sync::exchange(shared, &link, &mut recv).await?;
    go_live(shared, link, recv).await
}

/// The TLS exporter secret every hello transcript binds.
pub(super) fn exporter(conn: &Connection) -> Result<[u8; 32], SessionError> {
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, b"")
        .map_err(SessionError::Exporter)?;
    Ok(exporter)
}

/// The dialer's setup stream, refused if it carried 0-RTT data.
pub(super) async fn accept_stream(
    conn: &Connection,
) -> Result<(SendStream, RecvStream), SessionError> {
    let (send, recv) = conn.accept_bi().await?;
    if recv.is_0rtt() {
        return Err(SessionError::ZeroRtt);
    }
    Ok((send, recv))
}

pub(super) async fn read_hello(recv: &mut RecvStream) -> Result<Hello, SessionError> {
    let Some(Message::Hello(theirs)) = read_frame(recv).await? else {
        return Err(SessionError::Unexpected("expected a hello"));
    };
    Ok(theirs)
}

/// The link for a connection whose hellos verified, with its writer running.
pub(super) fn start_link(
    shared: &Arc<Shared>,
    conn: &Connection,
    peer: Fingerprint,
    role: Role,
    send: SendStream,
) -> Arc<Link> {
    let (control, bulk) = spawn_writer(conn.clone(), send);
    Arc::new(Link {
        id: shared.next_link_id(),
        conn: conn.clone(),
        peer,
        endpoint_id: conn.remote_id(),
        role,
        control,
        bulk,
        batches_requested: AtomicBool::new(false),
        serving_batches: AtomicBool::new(false),
        serving_log: AtomicBool::new(false),
    })
}

/// Step 5, once the logs are exchanged: registers the session and starts reading.
pub(super) async fn go_live(
    shared: &Arc<Shared>,
    link: Arc<Link>,
    recv: RecvStream,
) -> Result<Session, SessionError> {
    link.flush().await?;
    shared.register(&link)?;
    let peer = link.peer;
    shared.emit(SessionEvent::PeerConnected { peer }).await;
    tokio::spawn(read_loop(shared.clone(), link.clone(), recv));
    tokio::spawn(accept_block_streams(shared.clone(), link.clone()));
    Ok(Session {
        shared: shared.clone(),
        link,
    })
}

/// Closes the connection with the error's code, unless it is closed already: closing again
/// would replace the peer's reason with "locally closed".
pub(super) fn close_with(conn: &Connection, error: &SessionError) {
    if conn.close_reason().is_some() {
        return;
    }
    let reason = error.to_string();
    let reason = &reason.as_bytes()[..reason.len().min(120)];
    conn.close(VarInt::from_u32(error.close_code()), reason);
}

/// Writes queued messages to the control stream: the caller's control queue first, then
/// answers. Each queue keeps its own order.
fn spawn_writer(
    conn: Connection,
    mut send: SendStream,
) -> (mpsc::Sender<Message>, mpsc::Sender<Outgoing>) {
    let (control, mut control_queue) = mpsc::channel::<Message>(CONTROL_CAPACITY);
    let (bulk, mut bulk_queue) = mpsc::channel::<Outgoing>(BULK_CAPACITY);
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                biased;
                Some(message) = control_queue.recv() => Outgoing::Message(message),
                Some(item) = bulk_queue.recv() => item,
                else => break,
            };
            match next {
                Outgoing::Message(message) => {
                    if let Err(error) = write_frame(&mut send, &message).await {
                        if matches!(error, FrameError::TooLarge { .. }) {
                            close_with(&conn, &SessionError::Frame(error));
                        }
                        return;
                    }
                }
                Outgoing::Flush(done) => {
                    let _ = done.send(());
                }
            }
        }
        let _ = send.finish();
    });
    (control, bulk)
}

async fn read_loop(shared: Arc<Shared>, link: Arc<Link>, mut recv: RecvStream) {
    let mut log_intake: Option<Intake> = None;
    let error = loop {
        match read_frame(&mut recv).await {
            Ok(Some(message)) => {
                if let Err(error) = handle(&shared, &link, &mut log_intake, message).await {
                    break error;
                }
            }
            Ok(None) => break SessionError::Closed,
            Err(error) => break SessionError::Frame(error),
        }
    };
    close_with(&link.conn, &error);
    if shared.unregister(&link) {
        let reason = match &error {
            SessionError::Closed => "the peer finished the control stream".to_owned(),
            other => other.to_string(),
        };
        shared
            .emit(SessionEvent::PeerDisconnected {
                peer: link.peer,
                reason,
            })
            .await;
    }
}

async fn handle(
    shared: &Arc<Shared>,
    link: &Arc<Link>,
    log_intake: &mut Option<Intake>,
    message: Message,
) -> Result<(), SessionError> {
    match message {
        Message::LogHeads { heads } => {
            if heads.len() > MAX_HEADS {
                return Err(SessionError::Unexpected("too many log heads"));
            }
            let trust = shared.trust();
            if log_intake.is_none() && heads.iter().any(|head| !trust.hashes.contains(head)) {
                let have = trust.hashes.iter().copied().collect();
                link.push(Message::LogRequest { have: Some(have) })?;
                *log_intake = Some(Intake::default());
            }
            Ok(())
        }
        Message::LogRequest { have: Some(have) } => {
            log_sync::start_answer(shared, link, have).map(drop)
        }
        Message::LogRequest { have: None } => Ok(()),
        Message::LogEntries { entries } => {
            let intake = log_intake.as_mut().ok_or(SessionError::Unexpected(
                "log entries that were not requested",
            ))?;
            intake.apply(shared, entries).await
        }
        Message::LogEnd => match log_intake.take() {
            Some(_) => Ok(()),
            None => Err(SessionError::Unexpected("log end without a request")),
        },
        Message::RequestBatches(request) => {
            if link.serving_batches.swap(true, Ordering::AcqRel) {
                return Err(SessionError::Unexpected(
                    "a second batch request while one is answered",
                ));
            }
            let (shared, link) = (shared.clone(), link.clone());
            tokio::spawn(async move {
                let result = serve_batches(&shared, &link, request).await;
                link.serving_batches.store(false, Ordering::Release);
                if let Err(error) = result {
                    close_with(&link.conn, &error);
                }
            });
            Ok(())
        }
        Message::Batch(batch) => receive_batch(shared, link.peer, batch).await,
        Message::BatchesDone { folder, denied } => {
            if !link.batches_requested.swap(false, Ordering::AcqRel) {
                return Err(SessionError::Unexpected("batches done without a request"));
            }
            shared
                .emit(SessionEvent::BatchesDone {
                    peer: link.peer,
                    folder,
                    denied,
                })
                .await;
            Ok(())
        }
        Message::Hello(_) | Message::GetBlocks { .. } => Err(SessionError::Unexpected(
            "hello or block request on the control stream after setup",
        )),
        Message::Blocks { .. } | Message::BlocksEnd | Message::BlocksRefused(_) => {
            Err(SessionError::Unexpected("block data on the control stream"))
        }
    }
}

/// Answers from the store: every (author, epoch) it holds for the folder, from the requester's
/// progress or from the start for one it did not name, in pages of [`BATCH_PAGE`] batches,
/// one batch per frame. Read access is checked again before every page.
async fn serve_batches(
    shared: &Arc<Shared>,
    link: &Link,
    request: BatchRequest,
) -> Result<(), SessionError> {
    let folder = request.folder;
    let denied = Message::BatchesDone {
        folder: folder.clone(),
        denied: true,
    };
    if !shared.may_read(&link.peer, &folder) {
        return link.answer(denied).await;
    }
    let seen: BTreeMap<Fingerprint, BTreeMap<u64, u64>> = request
        .seen
        .into_iter()
        .map(|(author, epochs)| {
            let epochs = epochs.into_iter().map(|p| (p.epoch, p.next_seq)).collect();
            (author, epochs)
        })
        .collect();
    let epochs = {
        let (store, folder) = (shared.store.clone(), folder.clone());
        blocking(move || store.batch_epochs(&folder)).await?
    };
    for (author, epoch) in epochs {
        let mut seq = seen
            .get(&author)
            .and_then(|epochs| epochs.get(&epoch))
            .copied()
            .unwrap_or(0);
        loop {
            if !shared.may_read(&link.peer, &folder) {
                return link.answer(denied).await;
            }
            let page = {
                let (store, folder) = (shared.store.clone(), folder.clone());
                blocking(move || store.batches_from(&folder, &author, epoch, seq, BATCH_PAGE))
                    .await?
            };
            let full = page.len() == BATCH_PAGE;
            // `max` steps past an empty batch, which would otherwise repeat forever.
            let next = page.last().map(|batch| {
                let len = u64::try_from(batch.records.len()).unwrap_or(u64::MAX);
                batch
                    .first_seq
                    .saturating_add(len)
                    .max(seq.saturating_add(1))
            });
            for batch in page {
                link.answer(Message::Batch(batch)).await?;
            }
            match next {
                Some(next) if full => seq = next,
                _ => break,
            }
        }
    }
    link.answer(Message::BatchesDone {
        folder,
        denied: false,
    })
    .await
}

/// Accepts a batch from a peer that may read its folder, whose signature verifies, by an author
/// in the spec; stores it to relay later and reports it. A batch for a folder the peer may not
/// read, or by an unknown author, is dropped; a forged one ends the connection.
async fn receive_batch(
    shared: &Arc<Shared>,
    peer: Fingerprint,
    batch: SignedBatch,
) -> Result<(), SessionError> {
    if !shared.may_read(&peer, &batch.folder) {
        warn!(%peer, folder = batch.folder, "dropped a batch for a folder the peer may not read");
        return Ok(());
    }
    batch.verify(&shared.root).map_err(SessionError::BadBatch)?;
    if !shared.trust().spec.devices.contains_key(&batch.author) {
        warn!(%peer, author = %batch.author, "dropped a batch by an author not in the spec");
        return Ok(());
    }
    let stored = {
        let (store, batch) = (shared.store.clone(), batch.clone());
        blocking(move || store.put_batch(&batch)).await?
    };
    shared
        .emit(SessionEvent::RemoteBatch {
            peer,
            batch,
            stored,
        })
        .await;
    Ok(())
}

/// Serves at most [`MAX_BLOCK_STREAMS`] block streams at once; the next stream is accepted
/// only when one finishes.
async fn accept_block_streams(shared: Arc<Shared>, link: Arc<Link>) {
    let permits = Arc::new(Semaphore::new(MAX_BLOCK_STREAMS));
    loop {
        let Ok(permit) = permits.clone().acquire_owned().await else {
            return;
        };
        let Ok((send, recv)) = link.conn.accept_bi().await else {
            return;
        };
        if recv.is_0rtt() {
            close_with(&link.conn, &SessionError::ZeroRtt);
            return;
        }
        let (shared, peer) = (shared.clone(), link.peer);
        tokio::spawn(async move {
            transfer::serve(shared, peer, send, recv).await;
            drop(permit);
        });
    }
}
