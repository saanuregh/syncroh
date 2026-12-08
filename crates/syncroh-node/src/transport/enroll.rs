// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Headless enrollment (decision 26): a connection while this device holds no membership log,
//! only the root fingerprint pinned in `syncroh.toml` and the cluster ID (`cluster.id`, by
//! default the pin). Either side may have dialed.
//!
//! **A member dials** ([`accept`]) once an admin applied a spec listing this device, and runs
//! its normal setup unchanged. This side:
//!
//! 1. requires ML-KEM-1024 (checked before this module runs);
//! 2. reads the dialer's hello and verifies it against the key it presents, over the usual
//!    transcript: the TLS exporter, both EndpointIds (the dialer's as TLS authenticated it),
//!    the presented key's fingerprint, this device's fingerprint and the cluster ID. A valid
//!    signature shows the dialer holds that ML-DSA key and addressed this device in this
//!    cluster on this connection;
//! 3. answers with its own hello, which reveals only this device's public key, already
//!    printed by `syncroh device key` and listed in the spec.
//!
//! **This device dials** ([`dial`]) one of its `[network.addresses]`, as when a stateful
//! firewall drops connections to it and relays are off. It cannot know the acceptor's device
//! fingerprint, so:
//!
//! 1. it requires ML-KEM-1024, as above;
//! 2. it sends a hello signed over the enrolling dialer's variant transcript (role byte 3, a
//!    zero acceptor fingerprint; see `protocol::hello` for why it cannot be confused with a
//!    normal hello). The member accepts it only after the normal check fails and only for a
//!    device its spec lists with this EndpointId, then runs its normal setup and answers
//!    second, so it reveals nothing before this device proved its key;
//! 3. it verifies the member's normal acceptor hello against the key the member presents.
//!
//! Both directions then share the rest ([`receive_log`]):
//!
//! 4. ask for the peer's whole log and verify it from a genesis whose root is the cluster ID,
//!    or from a snapshot that carries such a genesis, one frame at a time within the usual
//!    entry, size and exchange limits; the pinned root must be the genesis root or one the
//!    log rotated to, and every head the peer announced must be in it;
//! 5. require that the log's effective spec lists the peer (the hello key's fingerprint with
//!    the TLS EndpointId) and this device (its fingerprint with its own EndpointId).
//!
//! Only then is the log stored and the session registered as any other. Any failure closes the
//! connection before anything is stored.
//!
//! What each side learns: the member learns this device's public key, after verifying it, and
//! sends it the log, as it would to any listed device; this device learns the member's public
//! key and the log, which it trusts only as far as the pinned root verifies it. Residual risk
//! (both directions): a member holding an old valid log enrolls this device into that older
//! view until a current member syncs it.

use std::sync::Arc;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use syncroh_core::crypto::{Fingerprint, PublicKey};
use syncroh_core::log::{Entry, Log, LogError, LogHash};

use super::log_sync::{Intake, read_heads};
use super::session::{
    Session, accept_stream, exporter, go_live, negotiated, read_hello, start_link,
};
use super::{ClusterIdentity, SessionError, Shared, blocking};
use crate::protocol::{
    Message, Party, Role, Transcript, read_frame, sign_enrolling_hello, sign_hello, verify_hello,
    write_frame,
};

pub(super) async fn accept(
    shared: &Arc<Shared>,
    conn: &Connection,
) -> Result<Session, SessionError> {
    let cluster = pinned(shared)?;
    let peer_id = conn.remote_id();
    let own_id = *shared.endpoint.id().as_bytes();
    let version = negotiated(conn)?;
    let exporter = exporter(conn, version)?;

    let (mut send, mut recv) = accept_stream(conn).await?;
    let theirs = read_hello(&mut recv).await?;
    let dialer = Party {
        endpoint_id: *peer_id.as_bytes(),
        device: theirs.device_key.fingerprint(),
    };
    let transcript = Transcript {
        exporter,
        dialer,
        acceptor: Party {
            endpoint_id: own_id,
            device: shared.device,
        },
        cluster_id: cluster.id,
    };
    let dialer_key = verify_hello(&theirs, &transcript, Role::Dialer, version)?;
    let hello = sign_hello(&shared.identity, &transcript, Role::Acceptor, version)
        .map_err(SessionError::Sign)?;
    write_frame(&mut send, &Message::Hello(hello)).await?;
    let peer = Peer {
        party: dialer,
        key: dialer_key,
        role: Role::Dialer,
        protocol: theirs.protocol,
    };
    receive_log(shared, cluster, conn, peer, send, recv).await
}

/// The dialing side of enrollment, toward a member at the other end of `conn`: see the module
/// docs.
pub(super) async fn dial(shared: &Arc<Shared>, conn: &Connection) -> Result<Session, SessionError> {
    let cluster = pinned(shared)?;
    let version = negotiated(conn)?;
    let exporter = exporter(conn, version)?;
    let mut transcript = Transcript {
        exporter,
        dialer: Party {
            endpoint_id: *shared.endpoint.id().as_bytes(),
            device: shared.device,
        },
        acceptor: Party {
            endpoint_id: *conn.remote_id().as_bytes(),
            // Unknown until the acceptor's hello; the variant transcript ignores it.
            device: shared.device,
        },
        cluster_id: cluster.id,
    };
    let (mut send, mut recv) = conn.open_bi().await?;
    let hello =
        sign_enrolling_hello(&shared.identity, &transcript, version).map_err(SessionError::Sign)?;
    write_frame(&mut send, &Message::Hello(hello)).await?;
    let theirs = read_hello(&mut recv).await?;
    transcript.acceptor.device = theirs.device_key.fingerprint();
    let acceptor_key = verify_hello(&theirs, &transcript, Role::Acceptor, version)?;
    let peer = Peer {
        party: transcript.acceptor,
        key: acceptor_key,
        role: Role::Acceptor,
        protocol: theirs.protocol,
    };
    receive_log(shared, cluster, conn, peer, send, recv).await
}

/// The cluster this device pinned; a device that pins none yet (it joins one with
/// `syncroh device join`) takes part in no enrollment.
fn pinned(shared: &Shared) -> Result<ClusterIdentity, SessionError> {
    shared.cluster().ok_or(SessionError::EnrollmentRefused(
        "this device pins no cluster root yet",
    ))
}

/// The other side of an enrollment connection, its hello verified.
struct Peer {
    party: Party,
    key: PublicKey,
    role: Role,
    /// The protocol version its hello announced.
    protocol: u16,
}

/// Steps 4 and 5 of the module docs, then the stored log and a live session. The peer runs
/// its normal log exchange: it sends its heads and an empty request, and answers this side's
/// request for everything.
async fn receive_log(
    shared: &Arc<Shared>,
    cluster: ClusterIdentity,
    conn: &Connection,
    peer: Peer,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<Session, SessionError> {
    write_frame(&mut send, &Message::LogHeads { heads: Vec::new() }).await?;
    write_frame(
        &mut send,
        &Message::LogRequest {
            have: Some(Vec::new()),
        },
    )
    .await?;
    let heads = read_heads(&mut recv).await?;
    let Some(Message::LogRequest { have: None }) = read_frame(&mut recv).await? else {
        return Err(SessionError::Unexpected("expected an empty log request"));
    };
    let (log, entries) = read_log(&mut recv, cluster.root, cluster.id).await?;

    let hashes: Vec<LogHash> = entries.iter().map(Entry::hash).collect::<Result<_, _>>()?;
    if heads.iter().any(|head| !hashes.contains(head)) {
        return Err(SessionError::EnrollmentRefused(
            "the peer's log lacks a head it announced",
        ));
    }
    let spec = log.current_spec();
    let lists = |device: &Fingerprint, endpoint_id: &[u8; 32]| {
        spec.devices
            .get(device)
            .is_some_and(|entry| entry.endpoint_id == *endpoint_id)
    };
    if !lists(&peer.party.device, &peer.party.endpoint_id) {
        return Err(SessionError::EnrollmentRefused(
            "the log does not list the peer with its endpoint",
        ));
    }
    if !lists(&shared.device, shared.endpoint.id().as_bytes()) {
        return Err(SessionError::EnrollmentRefused(
            "the log does not list this device with its endpoint",
        ));
    }

    let worker = shared.clone();
    let update = blocking(move || worker.enroll(log)).await?;
    shared.log_updated(update, true).await;
    shared.note_peer_heads(peer.party.device, &heads);
    shared.note_peer_protocol(peer.party.device, peer.protocol);
    shared.remember_key(peer.key).await;
    let own_role = peer.role.other();
    let link = start_link(
        shared,
        conn,
        peer.party.device,
        own_role,
        negotiated(conn)?,
        send,
    );
    go_live(shared, link, recv).await
}

/// Reads the whole log the dialer sends, verifying each frame from a genesis (or a snapshot's
/// genesis) whose root is the cluster ID before the next is read, then checks that the pinned
/// root is the genesis root or one the log rotated to.
async fn read_log(
    recv: &mut RecvStream,
    root: Fingerprint,
    cluster_id: Fingerprint,
) -> Result<(Log, Vec<Entry>), SessionError> {
    let mut intake = Intake::default();
    let mut log: Option<Log> = None;
    let mut entries = Vec::new();
    loop {
        match read_frame(recv).await? {
            Some(Message::LogEntries { entries: raw }) => {
                let frame = intake.admit(&raw)?;
                let verified = blocking(move || {
                    verify_frame(log, &cluster_id, &frame).map(|log| (log, frame))
                })
                .await?;
                log = Some(verified.0);
                entries.extend(verified.1);
            }
            Some(Message::LogEnd) => break,
            _ => return Err(SessionError::Unexpected("expected log entries")),
        }
    }
    let mut log = log.ok_or(LogError::Empty)?;
    log.pin_to(&root)?;
    Ok((log, entries))
}

fn verify_frame(
    log: Option<Log>,
    cluster_id: &Fingerprint,
    frame: &[Entry],
) -> Result<Log, LogError> {
    let mut rest = frame.iter();
    let mut log = match log {
        Some(log) => log,
        None => {
            let log = Log::from_first(rest.next().ok_or(LogError::Empty)?)?;
            if log.cluster_id() != *cluster_id {
                return Err(LogError::WrongCluster {
                    expected: *cluster_id,
                    found: log.cluster_id(),
                });
            }
            log
        }
    };
    for entry in rest {
        log.accept(entry.clone())?;
    }
    Ok(log)
}
