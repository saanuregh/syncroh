// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Step 5 of a session (see `session.rs`): reading the control stream once the session is
//! live (log heads and entries, batch requests and batches, proposals, acknowledgements, and
//! what peers hold of files they are still fetching),
//! answering batch requests from the store, and serving block and outboard requests on their
//! own streams.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use iroh::endpoint::RecvStream;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::SignedBatch;
use syncroh_core::planner::BatchRequest;
use tokio::sync::Semaphore;
use tracing::{debug, warn};

use super::log_sync::{self, Intake, MAX_HEADS};
use super::session::{Link, close_with};
use super::{MAX_BLOCK_STREAMS, SessionError, SessionEvent, Shared, blocking};
use crate::protocol::{Message, read_frame};
use crate::store::BatchOutcome;
use crate::transfer;

/// Batches read from the store per page while answering a request.
const BATCH_PAGE: usize = 64;

pub(super) async fn read_loop(shared: Arc<Shared>, link: Arc<Link>, mut recv: RecvStream) {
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
            shared.note_peer_heads(link.peer, &heads);
            let trust = shared.trust();
            if log_intake.is_none() && heads.iter().any(|head| !trust.hashes.contains(head)) {
                let have = trust.hashes.iter().copied().collect();
                link.push(Message::LogRequest { have: Some(have) })?;
                *log_intake = Some(Intake::default());
            }
            if !heads.is_empty() && heads.first() == trust.heads.first() {
                shared.offer_proposals(link).await;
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
        Message::LogEnd => {
            let Some(intake) = log_intake.take() else {
                return Err(SessionError::Unexpected("log end without a request"));
            };
            // Heads the peer announced while this request was answered were not requested;
            // ask again, but only after an answer that brought entries the log placed, so a
            // peer announcing heads it never sends, or that this log ignores, cannot keep the
            // exchange going.
            let trust = shared.trust();
            let lacking = shared
                .peer_heads()
                .get(&link.peer)
                .is_some_and(|heads| heads.iter().any(|head| !trust.hashes.contains(head)));
            if lacking && intake.brought_entries() {
                let have = trust.hashes.iter().copied().collect();
                link.push(Message::LogRequest { have: Some(have) })?;
                *log_intake = Some(Intake::default());
            }
            Ok(())
        }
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
        Message::Batch(batch) => receive_batch(shared, link.peer, batch, false).await,
        Message::PushedBatch(batch) => receive_batch(shared, link.peer, batch, true).await,
        Message::BaseBatch(chunk) => {
            receive_batch(shared, link.peer, chunk.into_batch(), false).await
        }
        Message::PushedBaseBatch(chunk) => {
            receive_batch(shared, link.peer, chunk.into_batch(), true).await
        }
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
        Message::Proposal(proposal) => shared.receive_proposal(link.peer, *proposal).await,
        Message::Ack(ack) => shared.receive_ack(link.peer, *ack).await,
        Message::Held {
            folder,
            content,
            ranges,
        } if link.version.shares_unfinished() => {
            let ranges = transfer::ranges_from_wire(&ranges)
                .ok_or(SessionError::Unexpected("malformed held ranges"))?;
            let peer = link.peer;
            if shared.may_read(&peer, &folder)
                && shared
                    .transfers
                    .note_held(peer, folder.clone(), content, ranges)
            {
                let event = SessionEvent::PeerHolds {
                    peer,
                    folder,
                    content,
                };
                shared.emit(event).await;
            }
            Ok(())
        }
        Message::Held { .. } => Err(SessionError::Unexpected(
            "held ranges in a version without them",
        )),
        Message::Hello(_) | Message::GetBlocks { .. } | Message::GetOutboard { .. } => Err(
            SessionError::Unexpected("hello or block request on the control stream after setup"),
        ),
        Message::Blocks { .. }
        | Message::BlocksEnd
        | Message::BlocksRefused(_)
        | Message::Outboard { .. }
        | Message::OutboardRefused { .. } => {
            Err(SessionError::Unexpected("block data on the control stream"))
        }
    }
}

/// Answers from the store: every (author, epoch) it holds for the folder, from the requester's
/// progress or from the start for one it did not name, in pages of [`BATCH_PAGE`] batches,
/// one batch per frame. Read access is checked again before every page. Epochs a base replaced
/// are archived, so a requester still inside one gets the base, from its start, instead.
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
        let (shared, folder) = (shared.clone(), folder.clone());
        blocking(move || shared.store.batch_epochs(&folder)).await?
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
                let (shared, folder) = (shared.clone(), folder.clone());
                blocking(move || {
                    shared
                        .store
                        .batches_from(&folder, &author, epoch, seq, BATCH_PAGE)
                })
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
                link.answer(Message::answer_batch(batch)).await?;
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
/// in the spec who may write or delete in the folder; stores it to relay later and reports it.
/// A batch for a folder the peer may not read, or by an unknown author or one who may not
/// change the folder, is dropped; a forged one ends the connection.
async fn receive_batch(
    shared: &Arc<Shared>,
    peer: Fingerprint,
    batch: SignedBatch,
    pushed: bool,
) -> Result<(), SessionError> {
    if !shared.may_read(&peer, &batch.folder) {
        warn!(%peer, folder = batch.folder, "dropped a batch for a folder the peer may not read");
        return Ok(());
    }
    batch
        .verify(&shared.cluster_id())
        .map_err(SessionError::BadBatch)?;
    let trust = shared.trust();
    if !trust.spec.devices.contains_key(&batch.author) {
        warn!(%peer, author = %batch.author, "dropped a batch by an author not in the spec");
        return Ok(());
    }
    if !trust.may_change(&batch.author, &batch.folder) {
        warn!(
            %peer,
            author = %batch.author,
            folder = batch.folder,
            "dropped a batch by an author who may not write or delete in the folder"
        );
        return Ok(());
    }
    drop(trust);
    let stored = {
        let (shared, batch) = (shared.clone(), batch.clone());
        blocking(move || shared.store.put_batch(&batch)).await?
    };
    if stored == BatchOutcome::Replaced {
        debug!(%peer, author = %batch.author, epoch = batch.epoch, "dropped a batch of a replaced epoch");
        return Ok(());
    }
    shared
        .emit(SessionEvent::RemoteBatch {
            peer,
            batch,
            stored,
            pushed,
        })
        .await;
    Ok(())
}

/// Serves at most [`MAX_BLOCK_STREAMS`] block streams at once; the next stream is accepted
/// only when one finishes.
pub(super) async fn accept_block_streams(shared: Arc<Shared>, link: Arc<Link>) {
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
        let (shared, peer, version) = (shared.clone(), link.peer, link.version);
        tokio::spawn(async move {
            transfer::serve(shared, peer, version, send, recv).await;
            drop(permit);
        });
    }
}
