// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One connection's state machine, the same on both sides:
//!
//! 1. Key exchange: refuse unless the handshake negotiated ML-KEM-1024.
//! 2. Membership: the peer's EndpointId must belong to a device in the current spec (and, when
//!    dialing, to the device asked for).
//! 3. Hello, in the version the ALPN negotiated: the dialer opens the control stream and sends
//!    its hello; the acceptor verifies it and answers with its own, so it reveals nothing to an
//!    unproven peer. Each side checks the hello key against the spec fingerprint and the
//!    transcript signature. An acceptor whose check of a listed dialer's signature fails tries
//!    the enrolling dialer's variant transcript (`protocol::hello`); the setup then goes on
//!    unchanged, and the dialer, which has no log, asks for all of it (`enroll.rs`).
//! 4. Log: heads, then missing entries, verified and stored before anything else
//!    (`log_sync.rs`); then the session is registered, which checks membership again against
//!    the updated spec and replaces an older session with the same device.
//! 5. Ready (`live.rs`): index and log messages on the control stream, block requests on their
//!    own streams. New log heads may come at any time; the spec they lead to can end the
//!    session.
//!
//! 0-RTT: no protocol step acts on early data because neither side reads before the handshake
//! completes. Dialing awaits the full handshake and never uses `into_0rtt`; accepting awaits
//! `Accepting`, then setup runs. The `is_0rtt` checks on accepted streams are a backstop that a
//! connection set up this way should never trip.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::EndpointId;
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::SignedBatch;
use syncroh_core::log::LogHash;
use syncroh_core::planner::{BatchRequest, BlockRequest};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::held::{Announcements, Announcer, announcements};
use super::log_sync;
use super::{SessionError, SessionEvent, Shared, close_code};
use crate::protocol::{
    FrameError, Hello, HelloError, Message, Party, Role, Transcript, Version, read_frame,
    sign_hello, verify_enrolling_hello, verify_hello, write_frame,
};
use crate::transfer::{self, FetchFailed, Fetched, Source, TransferError};

/// Messages the caller queues ([`Session::send_batch`], pushed log heads). Never awaited: a
/// full queue closes the session.
const CONTROL_CAPACITY: usize = 256;
/// Answers this side streams (batches, log entries); their tasks wait for room.
const BULK_CAPACITY: usize = 16;
/// Other authors' batches this side relays, written after the control queue; a full queue
/// skips the relay instead of closing the session.
const RELAY_CAPACITY: usize = 64;

pub(crate) enum Outgoing {
    /// Boxed: a message holding a batch is far larger than a flush.
    Message(Box<Message>),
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
    /// The protocol version the connection negotiated.
    pub(crate) version: Version,
    control: mpsc::Sender<Message>,
    relay: mpsc::Sender<Message>,
    /// What this device holds of files it is still fetching (`held.rs`).
    pub(super) held: Announcer,
    pub(crate) bulk: mpsc::Sender<Outgoing>,
    /// This side sent a batch request and awaits its `BatchesDone`.
    pub(crate) batches_requested: AtomicBool,
    /// This side is answering the peer's batch request.
    pub(crate) serving_batches: AtomicBool,
    /// This side is answering the peer's log request.
    pub(crate) serving_log: AtomicBool,
    /// A newer session with the same device took this one's place (`Shared::register`).
    pub(crate) replaced: AtomicBool,
    /// This device's head when it last offered the peer its open proposals.
    pub(crate) proposals_offered_at: std::sync::Mutex<Option<LogHash>>,
    /// Block streams this side may have open to the peer at once, as many as the peer serves
    /// ([`MAX_BLOCK_STREAMS`](super::MAX_BLOCK_STREAMS)), so further ones wait here rather
    /// than for the peer's stream credit under the frame timeout.
    pub(crate) block_streams: Arc<tokio::sync::Semaphore>,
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

    /// Queues a relayed message on its own queue, so relays never take room from this side's
    /// own messages; returns whether it was queued (false when the queue is full).
    pub(crate) fn offer(&self, message: Message) -> Result<bool, SessionError> {
        match self.relay.try_send(message) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SessionError::Closed),
        }
    }

    /// Queues an answer, waiting for room.
    pub(crate) async fn answer(&self, message: Message) -> Result<(), SessionError> {
        self.bulk
            .send(Outgoing::Message(Box::new(message)))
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

    /// The protocol version the connection negotiated.
    pub fn protocol(&self) -> Version {
        self.link.version
    }

    /// Queues a batch (`Command::SendBatch`) without waiting. Refused when the peer may not
    /// read the batch's folder.
    pub fn send_batch(&self, batch: SignedBatch) -> Result<(), SessionError> {
        self.check_readable(&batch)?;
        self.link.push(Message::pushed_batch(batch))
    }

    /// Queues another author's batch to pass on (decision 51) without waiting, on a queue of
    /// its own written after this side's own messages. Unlike [`Session::send_batch`] a full
    /// queue skips it rather than closing the session; returns whether it was queued. Refused when the peer may not read the batch's
    /// folder.
    pub fn relay_batch(&self, batch: SignedBatch) -> Result<bool, SessionError> {
        self.check_readable(&batch)?;
        self.link.offer(Message::pushed_batch(batch))
    }

    fn check_readable(&self, batch: &SignedBatch) -> Result<(), SessionError> {
        if self.shared.may_read(&self.link.peer, &batch.folder) {
            return Ok(());
        }
        Err(SessionError::NotPermitted {
            peer: self.link.peer,
            folder: batch.folder.clone(),
        })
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
    /// (`Command::RequestBlocks`), resuming from ranges an earlier attempt verified and, from a
    /// `syncroh/3` or later peer, keeping what the file at the request's path already holds
    /// (`transfer::delta`). On success the content is verified and complete there.
    pub async fn request_blocks(
        &self,
        folder_id: &str,
        request: &BlockRequest,
    ) -> Result<Fetched, TransferError> {
        transfer::fetch(&self.shared, self.piece_source(), folder_id, request).await
    }

    /// [`Session::request_blocks`] from this session and every session `joining` yields
    /// meanwhile, in pieces from all of them at once (`transfer::pieces`). `joining` should
    /// hold this session's source to begin with.
    pub(crate) async fn request_pieces(
        &self,
        folder_id: &str,
        request: &BlockRequest,
        joining: mpsc::UnboundedReceiver<Source>,
    ) -> Result<Fetched, Box<FetchFailed>> {
        transfer::fetch_from(&self.shared, folder_id, request, joining).await
    }

    /// What a fetch needs to take pieces from this session.
    pub(crate) fn piece_source(&self) -> Source {
        Source {
            peer: self.link.peer,
            link: self.link.id,
            conn: self.link.conn.clone(),
            version: self.link.version,
            streams: self.link.block_streams.clone(),
        }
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

    pub fn is_closed(&self) -> bool {
        self.link.conn.close_reason().is_some()
    }

    /// Whether the session ended because another session with the same device took its place,
    /// on this side or the peer's: the device is still reachable over that other session, or
    /// soon will be.
    pub fn replaced(&self) -> bool {
        if self.link.replaced.load(Ordering::Acquire) {
            return true;
        }
        matches!(
            self.link.conn.close_reason(),
            Some(ConnectionError::ApplicationClosed(close))
                if close.error_code == VarInt::from_u32(close_code::REPLACED)
        )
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
    if !shared.enrolled() {
        let Ok(_setup) = shared.enrollments.try_acquire() else {
            return Err(SessionError::Busy);
        };
        return match role {
            Role::Acceptor => super::enroll::accept(shared, conn).await,
            Role::Dialer => super::enroll::dial(shared, conn).await,
        };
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

    let version = negotiated(conn)?;
    let exporter = exporter(conn, version)?;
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
        cluster_id: shared.cluster_id(),
    };
    let hello =
        sign_hello(&shared.identity, &transcript, role, version).map_err(SessionError::Sign)?;

    let (mut send, mut recv) = match role {
        Role::Dialer => conn.open_bi().await?,
        Role::Acceptor => accept_stream(conn).await?,
    };
    if role == Role::Dialer {
        write_frame(&mut send, &Message::Hello(hello.clone())).await?;
    }
    let theirs = read_hello(&mut recv).await?;
    let peer_key = match verify_hello(&theirs, &transcript, role.other(), version) {
        Ok(key) => key,
        // The dialer may be a listed device that holds no log yet (`enroll.rs`). `peer` came
        // from the spec, so the spec lists its fingerprint with this EndpointId.
        Err(error @ HelloError::BadSignature(_)) if role == Role::Acceptor => {
            verify_enrolling_hello(&theirs, &transcript, version).map_err(|_| error)?
        }
        Err(error) => return Err(error.into()),
    };
    if role == Role::Acceptor {
        write_frame(&mut send, &Message::Hello(hello)).await?;
    }
    shared.note_peer_protocol(peer, theirs.protocol);
    shared.remember_key(peer_key).await;

    let link = start_link(shared, conn, peer, role, version, send);
    log_sync::exchange(shared, &link, &mut recv).await?;
    go_live(shared, link, recv).await
}

/// The protocol version the connection's ALPN names.
pub(super) fn negotiated(conn: &Connection) -> Result<Version, SessionError> {
    Version::from_alpn(conn.alpn()).ok_or(SessionError::UnknownAlpn)
}

/// The TLS exporter secret every hello transcript binds; its label is the version's ALPN.
pub(super) fn exporter(conn: &Connection, version: Version) -> Result<[u8; 32], SessionError> {
    exporter_with(conn, version.alpn())
}

/// The connection's 32-byte TLS exporter secret for `label`, with an empty context.
pub(crate) fn exporter_with(conn: &Connection, label: &[u8]) -> Result<[u8; 32], SessionError> {
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, label, b"")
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
    version: Version,
    send: SendStream,
) -> Arc<Link> {
    let (held, announcements) = announcements();
    let (control, relay, bulk) = spawn_writer(conn.clone(), send, announcements);
    Arc::new(Link {
        id: shared.next_link_id(),
        conn: conn.clone(),
        peer,
        endpoint_id: conn.remote_id(),
        role,
        version,
        control,
        relay,
        held,
        bulk,
        batches_requested: AtomicBool::new(false),
        serving_batches: AtomicBool::new(false),
        serving_log: AtomicBool::new(false),
        replaced: AtomicBool::new(false),
        proposals_offered_at: std::sync::Mutex::new(None),
        block_streams: Arc::new(tokio::sync::Semaphore::new(super::MAX_BLOCK_STREAMS)),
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
    // Log changes during setup (from this exchange or another session) pushed heads only to
    // registered sessions, so this one hears the current heads now. A failed push closes the
    // connection, which the read loop sees.
    let _ = link.push(Message::LogHeads {
        heads: shared.trust().heads.clone(),
    });
    shared.offer_proposals(&link).await;
    shared.offer_acks(&link).await;
    let peer = link.peer;
    shared.emit(SessionEvent::PeerConnected { peer }).await;
    tokio::spawn(super::live::read_loop(shared.clone(), link.clone(), recv));
    tokio::spawn(super::live::accept_block_streams(
        shared.clone(),
        link.clone(),
    ));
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
/// relays, then what this device holds of unfinished fetches, then answers. Each queue keeps
/// its own order.
fn spawn_writer(
    conn: Connection,
    mut send: SendStream,
    mut held: Announcements,
) -> (
    mpsc::Sender<Message>,
    mpsc::Sender<Message>,
    mpsc::Sender<Outgoing>,
) {
    let (control, mut control_queue) = mpsc::channel::<Message>(CONTROL_CAPACITY);
    let (relay, mut relay_queue) = mpsc::channel::<Message>(RELAY_CAPACITY);
    let (bulk, mut bulk_queue) = mpsc::channel::<Outgoing>(BULK_CAPACITY);
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                biased;
                Some(message) = control_queue.recv() => Outgoing::Message(Box::new(message)),
                Some(message) = relay_queue.recv() => Outgoing::Message(Box::new(message)),
                Some(messages) = held.next() => {
                    for message in messages {
                        if write_frame(&mut send, &message).await.is_err() {
                            return;
                        }
                    }
                    continue;
                }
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
    (control, relay, bulk)
}
