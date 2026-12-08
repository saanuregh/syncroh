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
//! The receiver decodes each frame against the content's root; bao-tree yields a 64 KiB group
//! only after its hash checked, and only then is it written to the temp file and its range
//! recorded as verified. A frame must cover only ranges asked for and not yet verified, and
//! must arrive within [`FRAME_IDLE_TIMEOUT`]. A transfer that stops, for any reason, keeps its
//! temp file and verified ranges, and the next request for the content (from any peer, on any
//! connection) asks only for the rest. Progress is kept in memory: after a restart the
//! transfer starts over, and `clean_temp` (at open and daily) removes the old part file once
//! it is a day old. A cancelled fetch ([`Transfers::cancel`]) drops its progress and part
//! file at once, or as soon as its running attempt ends.
//!
//! On a `syncroh/3` session the first attempt that finds a file at the request's path takes
//! what that older version still holds before it asks for blocks (`delta.rs`). Should the
//! finished file then not hash to the content, which per-group checks make unexpected, it is
//! fetched again whole.

mod delta;
mod progress;
mod serve;

use std::io;
use std::time::Duration;

use bao_tree::io::sync::DecodeResponseIter;
use bao_tree::io::{BaoContentItem, DecodeError};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges, blake3};
use iroh::endpoint::{Connection, ConnectionError};
use syncroh_core::planner::BlockRequest;
use tokio::time::error::Elapsed;
use tracing::debug;

use crate::protocol::{BlocksRefusal, FrameError, Message, Version, read_frame, write_frame};
use crate::scan::CHUNK_GROUP_LOG;
use crate::storage::{FolderHandle, StorageError, TempFile};
use crate::transport::{Shared, blocking};
use progress::Attempt;
pub(crate) use progress::{Transfers, discard_part_file};
pub(crate) use serve::{OutboardCache, serve};

/// BLAKE3 chunks (1 KiB) per [`Message::Blocks`] frame: 1 MiB, 16 chunk groups.
pub const PIECE_CHUNKS: u64 = 1024;
/// The most ranges one [`Message::GetBlocks`] may list; it stays under the small frame limit.
pub const MAX_REQUEST_RANGES: usize = 1024;
/// How long a fetch waits for the stream to open or the next frame.
pub const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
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

pub(crate) async fn fetch(
    shared: &Shared,
    conn: &Connection,
    version: Version,
    folder_id: &str,
    request: &BlockRequest,
) -> Result<Fetched, TransferError> {
    let folder = shared
        .folder(folder_id)
        .ok_or_else(|| TransferError::UnknownFolder(folder_id.to_owned()))?;
    let key = (folder_id.to_owned(), request.content);
    let earlier = shared.transfers.begin(&key)?;
    let mut attempt = Attempt {
        transfers: &shared.transfers,
        folder: folder.clone(),
        key,
        temp: None,
        verified: earlier.verified,
        delta_done: earlier.delta_done,
        finished: false,
    };
    let tree = BaoTree::new(request.size, block_size());
    let all = ChunkRanges::from(ChunkNum(0)..tree.chunks());

    let (opener, temp_name) = (folder.clone(), earlier.temp);
    let (mut temp, reopened) = blocking(move || open_or_create(&opener, temp_name)).await?;
    if !reopened {
        attempt.verified = ChunkRanges::empty();
        attempt.delta_done = false;
    }
    attempt.temp = Some(temp.name().to_owned());
    let resumed_from = byte_count(&attempt.verified, request.size);

    let mut reused = ChunkRanges::empty();
    if version.has_outboards() && !attempt.delta_done {
        let missing = &all - &attempt.verified;
        let (returned, kept) =
            delta::reuse_previous(conn, folder_id, &folder, request, tree, missing, temp).await;
        temp = returned;
        if let Some(kept) = kept {
            attempt.delta_done = true;
            attempt.verified |= kept.clone();
            reused = kept;
        }
    }
    temp = fetch_missing(conn, folder_id, request, tree, &mut attempt, temp).await?;
    // A failed finish removes or invalidates the part file, so the next attempt starts over.
    attempt.finished = true;
    match finish(&folder, temp, request.content).await {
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
            let temp = fetch_missing(conn, folder_id, request, tree, &mut attempt, temp).await?;
            attempt.finished = true;
            finish(&folder, temp, request.content).await?;
        }
        finished => finished?,
    }
    Ok(Fetched {
        resumed_from,
        reused: byte_count(&reused, request.size),
    })
}

/// Asks for everything not verified yet, in rounds of up to [`MAX_REQUEST_RANGES`] ranges; a
/// round that verifies nothing ends the fetch.
async fn fetch_missing(
    conn: &Connection,
    folder_id: &str,
    request: &BlockRequest,
    tree: BaoTree,
    attempt: &mut Attempt<'_>,
    mut temp: TempFile,
) -> Result<TempFile, TransferError> {
    let all = ChunkRanges::from(ChunkNum(0)..tree.chunks());
    loop {
        let missing = &all - &attempt.verified;
        if missing.is_empty() {
            return Ok(temp);
        }
        let ask = first_ranges(&missing, MAX_REQUEST_RANGES);
        let before = attempt.verified.clone();
        temp = fetch_round(conn, folder_id, request, tree, &ask, attempt, temp).await?;
        if attempt.verified == before {
            return Err(TransferError::Incomplete);
        }
    }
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

/// One block stream: asks for `ask` and writes what verifies. Returns the temp file, which
/// moves through blocking decode work.
async fn fetch_round(
    conn: &Connection,
    folder_id: &str,
    request: &BlockRequest,
    tree: BaoTree,
    ask: &ChunkRanges,
    attempt: &mut Attempt<'_>,
    mut temp: TempFile,
) -> Result<TempFile, TransferError> {
    let (mut send, mut recv) = tokio::time::timeout(FRAME_IDLE_TIMEOUT, conn.open_bi())
        .await
        .map_err(TransferError::Stalled)??;
    let get = Message::GetBlocks {
        folder: folder_id.to_owned(),
        content: request.content,
        ranges: ranges_to_wire(ask),
    };
    write_frame(&mut send, &get).await?;
    let _ = send.finish();
    loop {
        let frame = tokio::time::timeout(FRAME_IDLE_TIMEOUT, read_frame(&mut recv))
            .await
            .map_err(TransferError::Stalled)??;
        match frame {
            Some(Message::Blocks { ranges, encoded }) => {
                let part = ranges_from_wire(&ranges)
                    .ok_or(TransferError::Unexpected("malformed block ranges"))?;
                if part.is_empty() || !(ask - &attempt.verified).is_superset(&part) {
                    return Err(TransferError::Unrequested);
                }
                let content = request.content;
                let (returned, written, result) = blocking(move || {
                    let mut temp = temp;
                    let (written, result) = decode_into(&mut temp, content, tree, &part, &encoded);
                    (temp, written, result)
                })
                .await;
                temp = returned;
                attempt.verified |= written;
                result?;
            }
            Some(Message::BlocksEnd) => return Ok(temp),
            Some(Message::BlocksRefused(refusal)) => return Err(TransferError::Refused(refusal)),
            Some(_) => return Err(TransferError::Unexpected("expected blocks")),
            None => return Err(TransferError::Incomplete),
        }
    }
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

/// Decodes one frame, writing each verified group. Returns the ranges written, also when a
/// later group failed.
fn decode_into(
    temp: &mut TempFile,
    content: [u8; 32],
    tree: BaoTree,
    part: &ChunkRanges,
    encoded: &[u8],
) -> (ChunkRanges, Result<(), TransferError>) {
    let mut written = ChunkRanges::empty();
    let root = blake3::Hash::from_bytes(content);
    for item in DecodeResponseIter::new(root, tree, encoded, part) {
        match item {
            Ok(BaoContentItem::Leaf(leaf)) => {
                if let Err(error) = temp.write_at(leaf.offset, &leaf.data) {
                    return (written, Err(error.into()));
                }
                let end = leaf.offset + leaf.data.len() as u64;
                written |= ChunkRanges::from(
                    ChunkNum(leaf.offset / CHUNK_BYTES)..ChunkNum(end.div_ceil(CHUNK_BYTES)),
                );
            }
            Ok(BaoContentItem::Parent(_)) => {}
            Err(error) => return (written, Err(TransferError::Corrupt(error))),
        }
    }
    (written, Ok(()))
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

/// The first `limit` ranges of `ranges`.
fn first_ranges(ranges: &ChunkRanges, limit: usize) -> ChunkRanges {
    let mut out = ChunkRanges::empty();
    for (start, end) in ranges_to_wire(ranges).into_iter().take(limit) {
        out |= ChunkRanges::from(ChunkNum(start)..ChunkNum(end));
    }
    out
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

/// Sorted, disjoint, non-empty half-open ranges, at most [`MAX_REQUEST_RANGES`].
fn ranges_from_wire(ranges: &[(u64, u64)]) -> Option<ChunkRanges> {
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
