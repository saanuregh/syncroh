// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! iroh transport: the post-quantum TLS provider, the per-connection key-exchange check, and
//! [`Transport`], which opens and accepts authenticated `syncroh/3` or `syncroh/2` sessions
//! between enrolled devices.
//!
//! [`Transport`] does no planning: it verifies what peers send (membership, hello, log entries,
//! batch signatures, block hashes), stores verified log entries and batches, and hands them to
//! the caller as [`SessionEvent`]s. Authorization of records and merging are the planner's.
//!
//! Membership is enforced for the life of a session, not only at setup: whenever the log gains
//! entries (from any peer or [`Transport::reload_log`]), every session gets the new heads, and
//! sessions with peers the spec no longer lists are closed (decision 50). There is at most one
//! session per device; a new one replaces the old. A device without a log yet takes part only
//! in enrollment connections with a member, accepted or dialed (`enroll.rs`).
//!
//! # Driver contract
//!
//! Sessions wait on the event queue when it is full, so the caller must keep draining
//! [`SessionEvent`]s. [`Session::send_batch`] and [`Session::request_batches`] never wait:
//! they queue the message, and a session whose queue is full (the peer stopped reading) is
//! closed with [`close_code::BACKLOGGED`]. The event loop may therefore call them directly.

mod acks;
mod discovery;
mod enroll;
mod live;
mod log_sync;
mod proposals;
mod session;
mod shared;
mod trust;

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    ConnectError, ConnectOptions, ConnectingError, Connection, ConnectionError, Endpoint,
    ExportKeyingMaterialError, QuicTransportConfig, VarInt,
};
use iroh::{EndpointAddr, EndpointId, KeyParsingError};
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use syncroh_core::crypto::{CryptoError, Fingerprint, SigningKey};
use syncroh_core::index::{BatchError, SignedBatch};
use syncroh_core::log::{LogError, LogHash};
use syncroh_core::paths::NfcPath;
use syncroh_core::policy::PolicyError;
use syncroh_core::spec::EffectiveSpec;
use tokio::sync::mpsc;
use tokio::time::{Instant, error::Elapsed};

use crate::proposals::ProposalError;
use crate::protocol::{FrameError, HelloError, Role, Version};
use crate::storage::FolderHandle;
use crate::store::{BatchOutcome, Store, StoreError};

pub use acks::MAX_OFFERED_ACKS;
pub use discovery::{BindEndpointError, NetworkConfig, Relays, bind_endpoint, bind_pair_endpoint};
pub use proposals::Submitted;
pub use session::Session;
pub(crate) use session::exporter_with;
pub(crate) use shared::{LogUpdate, Shared};

/// The only key-exchange group accepted between syncroh devices (decision 9).
pub const DEVICE_KX_GROUP: NamedGroup = NamedGroup::MLKEM1024;

/// One deadline for dialing or accepting, the hello and the log exchange together.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Block streams one peer may have served at once.
pub const MAX_BLOCK_STREAMS: usize = 4;

const EVENT_CAPACITY: usize = 256;

/// Application close codes on a refused or failed connection.
pub mod close_code {
    pub const NORMAL: u32 = 0;
    pub const PROTOCOL: u32 = 1;
    /// The peer's endpoint, key exchange or key is not that of an enrolled device, or the spec
    /// no longer lists it.
    pub const NOT_ENROLLED: u32 = 2;
    pub const HELLO_REJECTED: u32 = 3;
    pub const FRAME_TOO_LARGE: u32 = 4;
    pub const LOG_REJECTED: u32 = 5;
    pub const INTERNAL: u32 = 6;
    /// Another connection with the same device took this one's place.
    pub const REPLACED: u32 = 7;
    /// The peer stopped reading and this side's send queue filled.
    pub const BACKLOGGED: u32 = 8;
}

/// TLS provider shared by device connections, relays and discovery.
///
/// ML-KEM-1024 comes first so devices negotiate it; the classical groups stay so that
/// n0's relays and discovery servers, which lack post-quantum support, remain reachable.
/// Device connections are held to [`DEVICE_KX_GROUP`] by [`require_device_kx_group`].
/// AES-128-GCM stays because QUIC Initial packets always use it (decision 31); AES-256-GCM
/// is listed first so peers running this provider choose it for traffic.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

/// QUIC limits for syncroh endpoints: a peer may open the control stream plus
/// [`MAX_BLOCK_STREAMS`] block streams, and no unidirectional streams, which syncroh never uses.
/// Unaccepted streams buffer data, so the stream count bounds what one peer can make this side
/// hold.
pub fn quic_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(1 + MAX_BLOCK_STREAMS as u32))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .build()
}

/// The key-exchange group a completed connection negotiated.
pub fn negotiated_kx_group(conn: &Connection) -> Option<NamedGroup> {
    conn.handshake_data()?
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

#[derive(Debug, thiserror::Error)]
#[error("peer negotiated key exchange {found:?}, syncroh devices require {DEVICE_KX_GROUP:?}")]
pub struct KxGroupError {
    pub found: Option<NamedGroup>,
}

/// Fails unless the connection negotiated [`DEVICE_KX_GROUP`].
pub fn require_device_kx_group(conn: &Connection) -> Result<(), KxGroupError> {
    match negotiated_kx_group(conn) {
        Some(DEVICE_KX_GROUP) => Ok(()),
        found => Err(KxGroupError { found }),
    }
}

/// Where verified content is inside a folder, to serve block requests. Called on the async
/// runtime, so it must answer from memory. The transport reads the path only in the folder
/// registered under the same id ([`Transport::add_folder`]).
pub type ContentLocator = Arc<dyn Fn(&str, &[u8; 32]) -> Option<Located> + Send + Sync>;

/// A [`ContentLocator`]'s answer for content the folder knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Located {
    At(ContentPlace),
    /// The device is fetching it itself; a peer asking hears
    /// [`BlocksRefusal::Fetching`](crate::protocol::BlocksRefusal::Fetching).
    Fetching,
}

/// A file the index holds with some content: its path, and the size and mtime its record
/// gives, so a server can tell a file that changed since from one whose outboard is only
/// missing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentPlace {
    pub path: NfcPath,
    pub size: u64,
    pub mtime_ns: i64,
}

/// What sessions report to the caller, in the order they happened per session.
#[derive(Debug)]
pub enum SessionEvent {
    /// The hello and the log exchange with `peer` succeeded.
    PeerConnected { peer: Fingerprint },
    /// The session with `peer` ended. Not sent for a session another one with the same device
    /// replaced.
    PeerDisconnected { peer: Fingerprint, reason: String },
    /// Log entries from a peer changed the effective spec (for `Event::SpecChanged`). Not sent
    /// for [`Transport::reload_log`], whose caller made the change.
    LogChanged { spec: EffectiveSpec },
    /// Cluster state changed without changing the effective spec: a proposal arrived, a root
    /// rotated, a snapshot landed, or a fork or refused late entry froze changes.
    ClusterChanged,
    /// A batch whose signature verified, from a peer that may read its folder. `stored` is the
    /// store's answer: a [`BatchOutcome::Conflict`] was not stored.
    RemoteBatch {
        peer: Fingerprint,
        batch: SignedBatch,
        stored: BatchOutcome,
        /// Sent unasked ([`crate::protocol::Message::PushedBatch`]) rather than as an answer
        /// to this side's batch request.
        pushed: bool,
    },
    /// `peer` finished answering a batch request (for `Event::PullDone`).
    BatchesDone {
        peer: Fingerprint,
        folder: String,
        denied: bool,
    },
    /// An acknowledgement from a peer changed what is stored of `folder`'s acknowledgements.
    AcksChanged { folder: String },
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("device {0} is not in the cluster spec")]
    UnknownDevice(Fingerprint),
    #[error("the cluster spec lists an invalid endpoint id for device {device}")]
    InvalidEndpointId {
        device: Fingerprint,
        #[source]
        source: KeyParsingError,
    },
    #[error("endpoint {found} is not the one the cluster spec lists for device {device}")]
    WrongEndpoint {
        device: Fingerprint,
        found: EndpointId,
    },
    #[error("endpoint {0} belongs to no device in the cluster spec")]
    NotEnrolled(EndpointId),
    #[error("enrollment refused: {0}")]
    EnrollmentRefused(&'static str),
    #[error(transparent)]
    KxGroup(#[from] KxGroupError),
    #[error("the peer opened a stream with 0-RTT data")]
    ZeroRtt,
    #[error("connecting")]
    Connect(#[source] ConnectError),
    #[error("accepting a connection")]
    Accept(#[source] ConnectingError),
    #[error("connection")]
    Connection(#[from] ConnectionError),
    #[error("the connection negotiated an ALPN this device does not speak")]
    UnknownAlpn,
    #[error("deriving the hello exporter: {0:?}")]
    Exporter(ExportKeyingMaterialError),
    #[error("peer hello")]
    Hello(#[from] HelloError),
    #[error("signing the hello")]
    Sign(#[source] CryptoError),
    #[error("frame")]
    Frame(#[from] FrameError),
    #[error("protocol violation: {0}")]
    Unexpected(&'static str),
    #[error("peer log entries")]
    Log(#[from] LogError),
    #[error("peer sent a batch that does not verify")]
    BadBatch(#[source] BatchError),
    #[error("index store")]
    Store(#[from] StoreError),
    #[error("cluster policies")]
    Policy(#[from] PolicyError),
    #[error("{peer} may not read folder {folder:?}")]
    NotPermitted { peer: Fingerprint, folder: String },
    #[error("a batch request to this peer is still being answered")]
    RequestPending,
    #[error("another session with this device is kept instead")]
    Replaced,
    #[error("the peer stopped reading; the session was closed")]
    Backlogged,
    #[error("too many enrollment setups at once; try again later")]
    Busy,
    #[error("connection setup timed out")]
    Timeout(#[source] Elapsed),
    #[error("the session is closed")]
    Closed,
    #[error("proposal")]
    Proposal(#[from] ProposalError),
    #[error("there is no open proposal {0}")]
    NoProposal(LogHash),
    #[error("acknowledgement")]
    Ack(#[from] syncroh_core::ack::AckError),
}

impl SessionError {
    /// The close code this error ends a connection with.
    pub fn close_code(&self) -> u32 {
        use close_code::*;
        match self {
            SessionError::UnknownDevice(_)
            | SessionError::InvalidEndpointId { .. }
            | SessionError::WrongEndpoint { .. }
            | SessionError::NotEnrolled(_)
            | SessionError::EnrollmentRefused(_)
            | SessionError::KxGroup(_) => NOT_ENROLLED,
            SessionError::Hello(_) => HELLO_REJECTED,
            SessionError::Frame(FrameError::TooLarge { .. }) => FRAME_TOO_LARGE,
            SessionError::Log(_) => LOG_REJECTED,
            SessionError::Store(_)
            | SessionError::Policy(_)
            | SessionError::Sign(_)
            | SessionError::Exporter(_) => INTERNAL,
            SessionError::Replaced => REPLACED,
            SessionError::Backlogged => BACKLOGGED,
            SessionError::Closed => NORMAL,
            _ => PROTOCOL,
        }
    }
}

/// Runs blocking store or storage work off the async runtime, re-raising a panic.
pub(crate) async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(out) => out,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// Which cluster a transport belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterIdentity {
    /// The pinned root the membership log is verified from (`cluster.root`).
    pub root: Fingerprint,
    /// The genesis root fingerprint that hellos and batch signatures bind (`cluster.id`).
    pub id: Fingerprint,
}

/// An iroh endpoint that speaks `syncroh/3`, or `syncroh/2` with devices that speak only that,
/// with the devices of one cluster. Cloning shares it.
#[derive(Clone)]
pub struct Transport {
    shared: Arc<Shared>,
}

impl Transport {
    /// Wraps `endpoint`, which must use [`crypto_provider`], [`quic_transport_config`] and
    /// accept the ALPNs of [`Version::CURRENT`] (see [`bind_endpoint`]). Loads and verifies
    /// the membership log from `store`, which blocks. Events from every session arrive on the
    /// returned receiver; see the module docs for the driver contract.
    pub fn new(
        endpoint: Endpoint,
        identity: SigningKey,
        cluster: ClusterIdentity,
        store: Arc<Store>,
        content: ContentLocator,
    ) -> Result<(Transport, mpsc::Receiver<SessionEvent>), SessionError> {
        Transport::build(endpoint, identity, Some(cluster), store, content, false)
    }

    /// As [`Transport::new`], for a device whose store may hold no membership log yet: it
    /// then accepts the one enrollment connection `enroll.rs` describes, and nothing else,
    /// until it holds a log. With a log it is the same as [`Transport::new`]. Without a
    /// `cluster` (no root pinned yet, so no log) it takes part in nothing until
    /// [`Transport::set_cluster`].
    pub fn awaiting_enrollment(
        endpoint: Endpoint,
        identity: SigningKey,
        cluster: Option<ClusterIdentity>,
        store: Arc<Store>,
        content: ContentLocator,
    ) -> Result<(Transport, mpsc::Receiver<SessionEvent>), SessionError> {
        Transport::build(endpoint, identity, cluster, store, content, true)
    }

    fn build(
        endpoint: Endpoint,
        identity: SigningKey,
        cluster: Option<ClusterIdentity>,
        store: Arc<Store>,
        content: ContentLocator,
        allow_unenrolled: bool,
    ) -> Result<(Transport, mpsc::Receiver<SessionEvent>), SessionError> {
        let (events, receiver) = mpsc::channel(EVENT_CAPACITY);
        let shared = Shared::new(
            endpoint,
            identity,
            cluster,
            store,
            content,
            events,
            allow_unenrolled,
        )?;
        Ok((
            Transport {
                shared: Arc::new(shared),
            },
            receiver,
        ))
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.shared.endpoint
    }

    /// After the endpoint closed: waits, up to `limit`, until no session task or other handle
    /// shares this transport's state any more, so its store is released when this handle
    /// goes. Session tasks end on their own once their connection closed, but may still be
    /// storing what arrived just before.
    pub async fn wait_released(&self, limit: Duration) {
        let deadline = Instant::now() + limit;
        while Arc::strong_count(&self.shared) > 1 {
            if Instant::now() >= deadline {
                tracing::warn!(
                    holders = Arc::strong_count(&self.shared) - 1,
                    "session tasks still hold the transport after {limit:?}; stopping without \
                     waiting for them"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Whether the device holds a membership log.
    pub fn is_enrolled(&self) -> bool {
        self.shared.enrolled()
    }

    /// The cluster this device belongs to; `None` on a device that pins no root yet.
    pub fn cluster(&self) -> Option<ClusterIdentity> {
        self.shared.cluster()
    }

    /// The pinned root; a zero fingerprint, from which nothing verifies, before one is pinned.
    pub fn root(&self) -> Fingerprint {
        self.shared.root()
    }

    /// The root on the log head's branch, or the pinned root before enrollment.
    pub fn head_root(&self) -> Fingerprint {
        self.shared.head_root()
    }

    /// The cluster ID that hellos, acknowledgements and batch signatures bind; zero before a
    /// root is pinned, when no folder runs.
    pub fn cluster_id(&self) -> Fingerprint {
        self.shared.cluster_id()
    }

    /// Pins the cluster a device without one just joined, so it can be enrolled; refused for
    /// any other cluster than the one already pinned.
    pub fn set_cluster(&self, cluster: ClusterIdentity) -> Result<(), SessionError> {
        self.shared.set_cluster(cluster)
    }

    /// The effective spec sessions currently enforce.
    pub fn spec(&self) -> EffectiveSpec {
        self.shared.trust().spec.clone()
    }

    /// Whether every device that may read `folder` may also read `other`.
    pub fn readers_may_read(&self, folder: &str, other: &str) -> bool {
        self.shared.trust().readers_may_read(folder, other)
    }

    /// A late entry for pruned history this device refused, which freezes cluster changes
    /// until a merge names it ([`syncroh_core::log::Log::refused_late`]).
    pub fn refused_late(&self) -> Option<LogHash> {
        self.shared.trust().refused_late
    }

    /// The log heads each device last announced to this one, connected or not.
    pub fn peer_heads(&self) -> std::collections::BTreeMap<Fingerprint, Vec<LogHash>> {
        self.shared.peer_heads()
    }

    /// The protocol version each device announced in its last verified hello to this one,
    /// connected or not, since this transport started.
    pub fn peer_protocols(&self) -> std::collections::BTreeMap<Fingerprint, u16> {
        self.shared.peer_protocols()
    }

    /// Offers and accepts only `newest` and the version before it, from the next connection
    /// on; for tests and embedders that stand in for a device from before a newer version.
    /// Sets the endpoint's accepted ALPNs too.
    pub fn set_newest_protocol(&self, newest: Version) {
        self.shared.set_newest_protocol(newest);
    }

    /// Makes `folder` servable and fetchable under `id`, replacing an earlier handle.
    pub fn add_folder(&self, id: &str, folder: FolderHandle) {
        self.shared.add_folder(id, folder);
    }

    pub fn remove_folder(&self, id: &str) {
        self.shared.remove_folder(id);
    }

    /// Drops what an interrupted fetch of `content` into folder `id` kept: its verified ranges
    /// and its part file. A fetch still running drops both when it ends.
    pub fn cancel_fetch(&self, id: &str, content: [u8; 32]) {
        if let Some(name) = self.shared.transfers.cancel(id, content)
            && let Some(folder) = self.shared.folder(id)
        {
            crate::transfer::discard_part_file(folder, name);
        }
    }

    /// Takes in log entries this device stored itself (`cluster apply`): feeds every stored
    /// entry through the verified log, pushes the new heads to every session and closes
    /// sessions with removed devices. Returns whether the effective spec changed.
    pub async fn reload_log(&self) -> Result<bool, SessionError> {
        let worker = self.shared.clone();
        let update = blocking(move || worker.reload_log()).await?;
        self.shared.log_updated(update, false).await;
        Ok(update.spec_changed)
    }

    /// Dials `device` at the endpoint the spec lists, finding its addresses through discovery.
    pub async fn connect(&self, device: &Fingerprint) -> Result<Session, SessionError> {
        let endpoint_id = self.spec_endpoint(device)?;
        self.connect_addr(device, EndpointAddr::new(endpoint_id))
            .await
    }

    /// Dials `device` at `addr`, whose id must be the endpoint the spec lists for it.
    pub async fn connect_addr(
        &self,
        device: &Fingerprint,
        addr: EndpointAddr,
    ) -> Result<Session, SessionError> {
        if self.spec_endpoint(device)? != addr.id {
            return Err(SessionError::WrongEndpoint {
                device: *device,
                found: addr.id,
            });
        }
        self.dial(addr, Some(*device)).await
    }

    /// While the device holds no log, dials `addr` (one of `[network.addresses]`) to be
    /// enrolled by the member there (`enroll.rs`): on success the log is stored and the
    /// session is live. Refused once the device is enrolled.
    pub async fn connect_enrolling(&self, addr: EndpointAddr) -> Result<Session, SessionError> {
        if self.is_enrolled() {
            return Err(SessionError::Unexpected("the device is enrolled already"));
        }
        self.dial(addr, None).await
    }

    /// Connects to `addr`, offering every version this device speaks, and runs the dialer's
    /// setup, all within one [`SETUP_TIMEOUT`].
    async fn dial(
        &self,
        addr: EndpointAddr,
        expected: Option<Fingerprint>,
    ) -> Result<Session, SessionError> {
        let deadline = Instant::now() + SETUP_TIMEOUT;
        let mut alpns = self.shared.newest_protocol().alpns().into_iter();
        let newest = alpns.next().expect("every version offers its own ALPN");
        let options = ConnectOptions::new().with_additional_alpns(alpns.collect());
        let endpoint = &self.shared.endpoint;
        let dial = async {
            let connecting = endpoint.connect_with_opts(addr, &newest, options).await?;
            Ok::<_, ConnectError>(connecting.await?)
        };
        let conn = tokio::time::timeout_at(deadline, dial)
            .await
            .map_err(SessionError::Timeout)?
            .map_err(SessionError::Connect)?;
        session::establish(self.shared.clone(), conn, Role::Dialer, expected, deadline).await
    }

    /// The next incoming connection; `None` once the endpoint is closed. Run
    /// [`IncomingSession::establish`] on its own task so a slow peer cannot hold up the loop.
    pub async fn accept(&self) -> Option<IncomingSession> {
        let incoming = self.shared.endpoint.accept().await?;
        Some(IncomingSession {
            shared: self.shared.clone(),
            incoming,
        })
    }

    fn spec_endpoint(&self, device: &Fingerprint) -> Result<EndpointId, SessionError> {
        let trust = self.shared.trust();
        let entry = trust
            .spec
            .devices
            .get(device)
            .ok_or(SessionError::UnknownDevice(*device))?;
        EndpointId::from_bytes(&entry.endpoint_id).map_err(|source| {
            SessionError::InvalidEndpointId {
                device: *device,
                source,
            }
        })
    }
}

/// An incoming connection before its handshake.
pub struct IncomingSession {
    shared: Arc<Shared>,
    incoming: iroh::endpoint::Incoming,
}

impl IncomingSession {
    /// Completes the TLS handshake, then the checks, hello and log exchange, all within one
    /// [`SETUP_TIMEOUT`].
    pub async fn establish(self) -> Result<Session, SessionError> {
        let deadline = Instant::now() + SETUP_TIMEOUT;
        let accepting = self.incoming.accept().map_err(SessionError::Connection)?;
        let conn = tokio::time::timeout_at(deadline, accepting)
            .await
            .map_err(SessionError::Timeout)?
            .map_err(SessionError::Accept)?;
        session::establish(self.shared, conn, Role::Acceptor, None, deadline).await
    }
}
