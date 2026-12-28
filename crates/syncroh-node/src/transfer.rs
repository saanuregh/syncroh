// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Verified block transfer over bao-tree (decision 2).
//!
//! Each request has its own bidirectional stream: the requester sends one
//! [`Message::GetBlocks`] with up to [`MAX_REQUEST_RANGES`] BLAKE3 chunk ranges it still needs.
//! The server answers only if the requester may read the folder, and checks that again before
//! every piece. It streams [`Message::Blocks`] frames of at most [`PIECE_CHUNKS`] chunks (16
//! chunk groups of 64 KiB), each bao-encoded on its own from the stored outboard and the file,
//! validated while encoding, and ends with [`Message::BlocksEnd`] or
//! [`Message::BlocksRefused`]. A peer has at most `MAX_BLOCK_STREAMS` streams served at once.
//!
//! The receiver asks for one piece of [`PIECE_BYTES`] per stream, from several peers at once
//! (`pieces.rs`). It decodes each frame against the content's root; bao-tree yields a 64 KiB
//! group only after its hash checked, and only then is it written to the temp file, unless a
//! copy from another peer was written there first, and its range recorded as verified. A frame
//! must cover only ranges asked for on its stream and not received there yet, and its bytes
//! must keep arriving: a stream silent for [`FRAME_IDLE_TIMEOUT`] fails. A transfer that stops,
//! for any reason, keeps its temp file and verified ranges, and the next request for the
//! content (from any peer, on any connection) asks only for the rest. Progress is kept in
//! memory: after a restart the transfer starts over, and `clean_temp` (at open and daily)
//! removes the old part file once it is a day old. A cancelled fetch ([`Transfers::cancel`])
//! drops its progress and part file at once, or as soon as its running attempt ends.
//!
//! A device serves what it verified of a file it is still fetching (`holding.rs`), and on
//! `syncroh/4` says which pieces that is, so devices that fetch the same file at the same time
//! take most of it from each other (`pieces.rs`).
//!
//! On a `syncroh/3` or later session the first attempt that finds a file at the request's path
//! takes what that older version still holds before it asks for blocks (`delta.rs`). When no peer
//! says what that is and one is still fetching the content, a fetch that holds nothing yet waits
//! for a later attempt, [`MAX_OUTBOARD_WAITS`] times at most. Should the finished file then not
//! hash to the content, which per-group checks make unexpected, it is fetched again whole.

mod crew;
mod delta;
mod holding;
mod pieces;
mod progress;
mod queue;
mod serve;
#[cfg(test)]
mod test_peer;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bao_tree::io::DecodeError;
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream};
use syncroh_core::planner::BlockRequest;
use tokio::sync::mpsc;
use tokio::time::error::Elapsed;
use tracing::debug;

use crate::protocol::{BlocksRefusal, FrameError, Message, read_frame_idle, write_frame};
use crate::scan::CHUNK_GROUP_LOG;
use crate::storage::{FolderHandle, StorageError, TempFile};
use crate::transport::{Shared, blocking};
use crew::Crew;
pub(crate) use crew::{FetchFailed, Source};
use delta::Delta;
use pieces::{Job, PartFile, peers_for};
pub use pieces::{MAX_IN_FLIGHT_PER_PEER, MAX_PEERS_PER_FETCH, PIECE_BYTES};
use progress::{Attempt, DeltaDone};
pub(crate) use progress::{Transfers, discard_part_file};
pub use queue::MAX_COPIES;
pub(crate) use serve::{OutboardCache, serve};

/// BLAKE3 chunks (1 KiB) per [`Message::Blocks`] frame: 1 MiB, 16 chunk groups.
pub const PIECE_CHUNKS: u64 = 1024;
/// The most ranges one [`Message::GetBlocks`] may list; it stays under the small frame limit.
pub const MAX_REQUEST_RANGES: usize = 1024;
/// How long a fetch waits for the stream to open or the next frame.
pub const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How many attempts of one fetch end to wait for an outboard, about six minutes with the
/// node's pauses between them. Peers that each hold only a part may never get the outboard, and
/// then only blocks finish the file.
const MAX_OUTBOARD_WAITS: u32 = 10;
const CHUNK_BYTES: u64 = 1024;

/// A completed fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// Verified bytes an earlier, interrupted attempt left, which this one did not fetch again.
    pub resumed_from: u64,
    /// Bytes this attempt took from the older version of the file at the request's path
    /// instead of fetching them (in-place delta).
    pub reused: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("no folder is registered as {0:?}")]
    UnknownFolder(String),
    #[error("the peer refused: {0}")]
    Refused(BlocksRefusal),
    /// The peer lacks part of what it was asked for; `held` is what it can serve already.
    #[error("the peer is still fetching this content")]
    StillFetching { held: ChunkRanges },
    #[error("a fetch of this content into this folder is already running")]
    Busy,
    #[error("the peer sent data that does not verify")]
    Corrupt(#[source] DecodeError),
    #[error("the peer sent ranges that were not requested or are already verified")]
    Unrequested,
    #[error("the peer sent nothing for {FRAME_IDLE_TIMEOUT:?}")]
    Stalled(#[source] Elapsed),
    #[error("the transfer ended before the content was complete")]
    Incomplete,
    #[error("protocol violation: {0}")]
    Unexpected(&'static str),
    #[error("connection")]
    Connection(#[from] ConnectionError),
    #[error("block stream")]
    Frame(#[from] FrameError),
    #[error("storage")]
    Storage(#[from] StorageError),
}

fn block_size() -> BlockSize {
    BlockSize::from_chunk_log(CHUNK_GROUP_LOG)
}

/// A transfer's or an outboard's key: the folder id and the content.
type ContentKey = (String, [u8; 32]);

/// Fetches `request` into the folder's `.syncroh/tmp` from one session; see [`fetch_from`].
pub(crate) async fn fetch(
    shared: &Shared,
    source: Source,
    folder_id: &str,
    request: &BlockRequest,
) -> Result<Fetched, TransferError> {
    let (sources, joining) = mpsc::unbounded_channel();
    let _ = sources.send(source);
    drop(sources);
    fetch_from(shared, folder_id, request, joining)
        .await
        .map_err(|failed| failed.error)
}

/// Fetches `request` into the folder's `.syncroh/tmp` from the sessions `joining` yields:
/// those waiting there at the start, and any that arrive while it runs. Resumes from what an
/// earlier attempt verified, keeps what the file at the request's path holds (from a
/// `syncroh/3` or later peer, `delta.rs`), then takes the rest in pieces from every peer at once
/// (`pieces.rs`). On success the content is verified and complete there.
pub(crate) async fn fetch_from(
    shared: &Shared,
    folder_id: &str,
    request: &BlockRequest,
    joining: mpsc::UnboundedReceiver<Source>,
) -> Result<Fetched, Box<FetchFailed>> {
    let mut crew = Crew::new(joining, peers_for(request.size));
    crew.wait_for_one().await;
    let result = fetch_with(shared, folder_id, request, &mut crew).await;
    result.map_err(|error| {
        Box::new(FetchFailed {
            error,
            peer: crew.last_peer,
            not_found: crew.not_found.clone(),
        })
    })
}

async fn fetch_with(
    shared: &Shared,
    folder_id: &str,
    request: &BlockRequest,
    crew: &mut Crew,
) -> Result<Fetched, TransferError> {
    let folder = shared
        .folder(folder_id)
        .ok_or_else(|| TransferError::UnknownFolder(folder_id.to_owned()))?;
    let key = (folder_id.to_owned(), request.content);
    let tree = BaoTree::new(request.size, block_size());
    let earlier = shared.transfers.begin(&key, tree.chunks())?;
    let mut attempt = Attempt {
        transfers: &shared.transfers,
        folder: folder.clone(),
        key,
        chunks: tree.chunks(),
        temp: None,
        verified: earlier.verified,
        delta_done: earlier.delta_done,
        outboard_waits: earlier.outboard_waits,
        finished: false,
        news: earlier.news,
    };
    let all = ChunkRanges::from(ChunkNum(0)..tree.chunks());
    let job = Job {
        folder_id: folder_id.to_owned(),
        content: request.content,
        tree,
        holding: shared
            .transfers
            .share(&attempt.key, &folder, tree, &attempt.verified),
    };

    // Stopped since: its holdings were released, perhaps before this one was there.
    if shared.folder(folder_id).is_none() {
        shared.transfers.release(folder_id, request.content);
    }

    let (opener, temp_name) = (folder.clone(), earlier.temp);
    let (mut temp, reopened) = blocking(move || open_or_create(&opener, temp_name)).await?;
    if !reopened {
        attempt.verified = ChunkRanges::empty();
        attempt.delta_done = DeltaDone::No;
    }
    attempt.temp = Some(temp.name().to_owned());
    let resumed_from = byte_count(&attempt.verified, request.size);

    let mut reused = ChunkRanges::empty();
    match (attempt.delta_done, &job.holding) {
        (DeltaDone::No, _) => {
            let missing = &all - &attempt.verified;
            let sources = crew.outboard_sources();
            let (returned, delta) =
                delta::reuse_previous(sources, &job, &folder, request, missing, temp).await;
            temp = returned;
            match delta {
                Delta::Reused(kept) => {
                    attempt.delta_done = DeltaDone::WithOutboard;
                    attempt.verified |= kept.clone();
                    reused = kept;
                }
                Delta::Wrong => attempt.delta_done = DeltaDone::WithoutOutboard,
                // Blocks taken now would be the whole file, and a later attempt may get the
                // outboard.
                Delta::StillFetching(peer)
                    if attempt.verified.is_empty()
                        && attempt.outboard_waits < MAX_OUTBOARD_WAITS =>
                {
                    attempt.outboard_waits += 1;
                    crew.last_peer = Some(peer);
                    let held = ChunkRanges::empty();
                    return Err(TransferError::StillFetching { held });
                }
                Delta::StillFetching(_) | Delta::Open => {}
            }
        }
        // Other devices may wait for the outboard, which went with the holding when the folder
        // restarted.
        (DeltaDone::WithOutboard, Some(holding)) if !holding.has_outboard() => {
            delta::fetch_outboard_again(crew.outboard_sources(), &job, request, holding).await;
        }
        _ => {}
    }
    let temp = fetch_pieces(shared, &job, crew, &mut attempt, temp).await?;
    // A failed finish removes or invalidates the part file, so the next attempt starts over.
    attempt.finished = true;
    let finished = match finish(&folder, temp, request.content).await {
        Err(TransferError::Storage(StorageError::ContentMismatch { .. })) if !reused.is_empty() => {
            debug!(
                folder_id,
                path = %request.path,
                "the content built on the previous version does not hash to its root; fetching \
                 it whole"
            );
            attempt.finished = false;
            attempt.verified = ChunkRanges::empty();
            reused = ChunkRanges::empty();
            let creator = folder.clone();
            let temp = blocking(move || creator.create_temp()).await?;
            attempt.temp = Some(temp.name().to_owned());
            let temp = fetch_pieces(shared, &job, crew, &mut attempt, temp).await?;
            attempt.finished = true;
            finish(&folder, temp, request.content).await
        }
        finished => finished,
    };
    if finished.is_err()
        && let Some(holding) = &job.holding
    {
        holding.clear();
    }
    finished?;
    Ok(Fetched {
        resumed_from,
        reused: byte_count(&reused, request.size),
    })
}

/// Fetches every range not verified in `attempt` into `temp` from the crew's peers, and hands
/// the file back once nothing else writes into it. Meanwhile peers may take from it what is
/// verified.
async fn fetch_pieces(
    shared: &Shared,
    job: &Job,
    crew: &mut Crew,
    attempt: &mut Attempt<'_>,
    temp: TempFile,
) -> Result<TempFile, TransferError> {
    if let Some(holding) = &job.holding {
        holding.start(&attempt.folder, temp.name(), &attempt.verified);
        shared.announce_held(&job.folder_id, job.content, &holding.held(), None);
    }
    let part = Arc::new(PartFile::new(temp, attempt.verified.clone()));
    pieces::run(shared, job, crew, attempt, &part).await?;
    blocking(move || part.take())
        .await
        .ok_or(TransferError::Unexpected("the part file was taken twice"))
}

/// Opens a stream on `conn` and sends `request` as its only frame.
async fn open_request(
    conn: &Connection,
    request: &Message,
) -> Result<(SendStream, RecvStream), TransferError> {
    let (mut send, recv) = tokio::time::timeout(FRAME_IDLE_TIMEOUT, conn.open_bi())
        .await
        .map_err(TransferError::Stalled)??;
    write_frame(&mut send, request).await?;
    let _ = send.finish();
    Ok((send, recv))
}

/// The next frame on `recv`; fails once the peer sends nothing for [`FRAME_IDLE_TIMEOUT`].
async fn read_answer(recv: &mut RecvStream) -> Result<Option<Message>, TransferError> {
    Ok(read_frame_idle(recv, FRAME_IDLE_TIMEOUT).await?)
}

/// Checks the whole part file against `content` and keeps it as that content.
async fn finish(
    folder: &FolderHandle,
    temp: TempFile,
    content: [u8; 32],
) -> Result<(), TransferError> {
    let folder = folder.clone();
    blocking(move || folder.finish_temp(temp, &content)).await?;
    Ok(())
}

/// Reopens the earlier part file, or creates one when there was none or it was cleaned away.
/// Returns whether it reopened one.
fn open_or_create(
    folder: &FolderHandle,
    name: Option<String>,
) -> Result<(TempFile, bool), StorageError> {
    if let Some(name) = name {
        match folder.open_temp(&name) {
            Ok(temp) => return Ok((temp, true)),
            Err(StorageError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                debug!(
                    name,
                    "part file of an interrupted transfer is gone; starting over"
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok((folder.create_temp()?, false))
}

fn byte_count(ranges: &ChunkRanges, size: u64) -> u64 {
    ranges_to_wire(ranges)
        .into_iter()
        .map(|(start, end)| {
            let end = end.saturating_mul(CHUNK_BYTES).min(size);
            end.saturating_sub(start.saturating_mul(CHUNK_BYTES))
        })
        .sum()
}

fn ranges_to_wire(ranges: &ChunkRanges) -> Vec<(u64, u64)> {
    ranges
        .boundaries()
        .chunks(2)
        .map(|pair| match pair {
            [start, end] => (start.0, end.0),
            [start] => (start.0, u64::MAX),
            _ => unreachable!("chunks(2) yields one or two boundaries"),
        })
        .collect()
}

/// The messages that say `ranges` of `content` are held here: none for no ranges, else as many
/// as [`MAX_REQUEST_RANGES`] takes.
pub(crate) fn held_messages(folder: &str, content: [u8; 32], ranges: &ChunkRanges) -> Vec<Message> {
    ranges_to_wire(ranges)
        .chunks(MAX_REQUEST_RANGES)
        .map(|ranges| Message::Held {
            folder: folder.to_owned(),
            content,
            ranges: ranges.to_vec(),
        })
        .collect()
}

/// Sorted, disjoint, non-empty half-open ranges, at most [`MAX_REQUEST_RANGES`].
pub(crate) fn ranges_from_wire(ranges: &[(u64, u64)]) -> Option<ChunkRanges> {
    if ranges.len() > MAX_REQUEST_RANGES {
        return None;
    }
    let mut out = ChunkRanges::empty();
    let mut previous_end = None;
    for &(start, end) in ranges {
        if start >= end || previous_end.is_some_and(|previous| start <= previous) {
            return None;
        }
        out |= ChunkRanges::from(ChunkNum(start)..ChunkNum(end));
        previous_end = Some(end);
    }
    Some(out)
}
