// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Headless enrollment (decision 26): the acceptor side of a connection while this device
//! holds no membership log, only the root fingerprint pinned in `syncroh.toml`.
//!
//! A member dials the new device once an admin applied a spec listing it, and runs its normal
//! setup unchanged. This side:
//!
//! 1. requires ML-KEM-1024 (checked before this module runs);
//! 2. reads the dialer's hello and verifies it against the key it presents, over the usual
//!    transcript: the TLS exporter, both EndpointIds (the dialer's as TLS authenticated it),
//!    the presented key's fingerprint, this device's fingerprint and the pinned root. A valid
//!    signature shows the dialer holds that ML-DSA key and addressed this device in this
//!    cluster on this connection;
//! 3. answers with its own hello, which reveals only this device's public key, already
//!    printed by `syncroh device key` and listed in the spec;
//! 4. asks for the dialer's whole log and verifies it from the pinned root, one frame at a
//!    time within the usual entry, size and exchange limits; every head the dialer announced
//!    must be in it;
//! 5. requires that the log's effective spec lists the dialer (the hello key's fingerprint
//!    with the TLS EndpointId) and this device (its fingerprint with its own EndpointId).
//!
//! Only then is the log stored and the session registered as any other. Any failure closes the
//! connection before anything is stored.

use std::sync::Arc;

use iroh::endpoint::{Connection, RecvStream};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Entry, Log, LogError, LogHash};

use super::log_sync::{Intake, read_heads};
use super::session::{Session, accept_stream, exporter, go_live, read_hello, start_link};
use super::{SessionError, Shared, blocking};
use crate::protocol::{
    Message, Party, Role, Transcript, read_frame, sign_hello, verify_hello, write_frame,
};

pub(super) async fn accept(
    shared: &Arc<Shared>,
    conn: &Connection,
) -> Result<Session, SessionError> {
    let peer_id = conn.remote_id();
    let own_id = *shared.endpoint.id().as_bytes();
    let exporter = exporter(conn)?;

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
        root: shared.root,
    };
    let dialer_key = verify_hello(&theirs, &transcript, Role::Dialer)?;
    let hello =
        sign_hello(&shared.identity, &transcript, Role::Acceptor).map_err(SessionError::Sign)?;
    write_frame(&mut send, &Message::Hello(hello)).await?;

    let heads = read_heads(&mut recv).await?;
    write_frame(&mut send, &Message::LogHeads { heads: Vec::new() }).await?;
    let Some(Message::LogRequest { have: None }) = read_frame(&mut recv).await? else {
        return Err(SessionError::Unexpected("expected an empty log request"));
    };
    write_frame(
        &mut send,
        &Message::LogRequest {
            have: Some(Vec::new()),
        },
    )
    .await?;
    let (log, entries) = read_log(&mut recv, shared.root).await?;

    let hashes: Vec<LogHash> = entries.iter().map(Entry::hash).collect::<Result<_, _>>()?;
    if heads.iter().any(|head| !hashes.contains(head)) {
        return Err(SessionError::EnrollmentRefused(
            "the dialer's log lacks a head it announced",
        ));
    }
    let spec = log.current_spec();
    let lists = |device: &Fingerprint, endpoint_id: &[u8; 32]| {
        spec.devices
            .get(device)
            .is_some_and(|entry| entry.endpoint_id == *endpoint_id)
    };
    if !lists(&dialer.device, &dialer.endpoint_id) {
        return Err(SessionError::EnrollmentRefused(
            "the log does not list the dialer with its endpoint",
        ));
    }
    if !lists(&shared.device, &own_id) {
        return Err(SessionError::EnrollmentRefused(
            "the log does not list this device with its endpoint",
        ));
    }

    let worker = shared.clone();
    let update = blocking(move || worker.enroll(log, &entries)).await?;
    shared.log_updated(update, true).await;
    shared.note_peer_heads(dialer.device, &heads);
    shared.remember_key(dialer_key).await;
    let link = start_link(shared, conn, dialer.device, Role::Acceptor, send);
    go_live(shared, link, recv).await
}

/// Reads the whole log the dialer sends, verifying each frame from the pinned root before the
/// next is read.
async fn read_log(
    recv: &mut RecvStream,
    root: Fingerprint,
) -> Result<(Log, Vec<Entry>), SessionError> {
    let mut intake = Intake::default();
    let mut log: Option<Log> = None;
    let mut entries = Vec::new();
    loop {
        match read_frame(recv).await? {
            Some(Message::LogEntries { entries: raw }) => {
                let frame = intake.admit(&raw)?;
                let verified =
                    blocking(move || verify_frame(log, &root, &frame).map(|log| (log, frame)))
                        .await?;
                log = Some(verified.0);
                entries.extend(verified.1);
            }
            Some(Message::LogEnd) => break,
            _ => return Err(SessionError::Unexpected("expected log entries")),
        }
    }
    Ok((log.ok_or(LogError::Empty)?, entries))
}

fn verify_frame(log: Option<Log>, root: &Fingerprint, frame: &[Entry]) -> Result<Log, LogError> {
    let mut rest = frame.iter();
    let mut log = match log {
        Some(log) => log,
        None => {
            let genesis = rest.next().ok_or(LogError::Empty)?;
            Log::verify_from_root(root, std::slice::from_ref(genesis))?
        }
    };
    for entry in rest {
        log.accept(entry.clone())?;
    }
    Ok(log)
}
