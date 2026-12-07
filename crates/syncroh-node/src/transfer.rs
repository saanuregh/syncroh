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

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{DecodeResponseIter, ReadAt, encode_ranges_validated};
use bao_tree::io::{BaoContentItem, DecodeError, EncodeError, round_up_to_chunks_groups};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges, blake3};
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::BlockRequest;
use tokio::time::error::Elapsed;
use tracing::debug;

use crate::protocol::{BlocksRefusal, FrameError, Message, read_frame, write_frame};
use crate::scan::{CHUNK_GROUP_LOG, FileVersion, Rebuilt, load_or_rebuild_outboard};
use crate::storage::{FolderHandle, StorageError, TempFile};
use crate::transport::{ContentPlace, Located, Shared, blocking};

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
type LoadedOutboards = HashMap<ContentKey, Weak<PostOrderMemOutboard>>;

/// Outboards being served, shared by concurrent streams for the same content so each is held
/// once; dropped with the last stream. Also the file versions whose rebuild found other
/// content, so a stale record is not hashed again for every request.
#[derive(Default)]
pub(crate) struct OutboardCache {
    loaded: Mutex<LoadedOutboards>,
    failed: Arc<Mutex<FailedRebuilds>>,
}

/// Failed rebuilds remembered at most; the set starts over beyond this.
const MAX_FAILED_REBUILDS: usize = 4096;

impl OutboardCache {
    /// The outboard for `content`, which the index holds at `place` in the folder, building
    /// it from the file when none is stored (see [`load_or_rebuild_outboard`]).
    async fn get(
        &self,
        folder_id: &str,
        folder: &FolderHandle,
        place: &ContentPlace,
        content: [u8; 32],
    ) -> Result<Option<Arc<PostOrderMemOutboard>>, StorageError> {
        let key = (folder_id.to_owned(), content);
        if let Some(outboard) = self.lock().get(&key).and_then(Weak::upgrade) {
            return Ok(Some(outboard));
        }
        let expected = FileVersion {
            path: place.path.clone(),
            size: place.size,
            mtime_ns: place.mtime_ns,
        };
        let (loader, failed, failed_key) = (folder.clone(), self.failed.clone(), key.clone());
        let load = move || {
            let known_bad = |version: &FileVersion| {
                lock_failed(&failed).contains(&(failed_key.clone(), version.clone()))
            };
            let rebuilt = load_or_rebuild_outboard(&loader, &expected, &content, &known_bad)?;
            if let Rebuilt::Mismatch(version) = &rebuilt {
                let mut failed = lock_failed(&failed);
                if failed.len() >= MAX_FAILED_REBUILDS {
                    failed.clear();
                }
                failed.insert((failed_key, version.clone()));
            }
            Ok::<_, StorageError>(rebuilt)
        };
        let Rebuilt::Outboard(outboard) = blocking(load).await? else {
            return Ok(None);
        };
        let outboard = Arc::new(outboard);
        let mut loaded = self.lock();
        loaded.retain(|_, weak| weak.strong_count() > 0);
        loaded.insert(key, Arc::downgrade(&outboard));
        Ok(Some(outboard))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LoadedOutboards> {
        self.loaded.lock().expect("outboard cache lock poisoned")
    }
}

type FailedRebuilds = HashSet<(ContentKey, FileVersion)>;

fn lock_failed(failed: &Mutex<FailedRebuilds>) -> std::sync::MutexGuard<'_, FailedRebuilds> {
    failed.lock().expect("failed rebuild lock poisoned")
}

/// Interrupted fetches by (folder id, content).
#[derive(Default)]
pub(crate) struct Transfers {
    partial: Mutex<HashMap<ContentKey, Partial>>,
}

struct Partial {
    temp: Option<String>,
    verified: ChunkRanges,
    running: bool,
    /// Cancelled while an attempt ran: the attempt drops its progress and part file when it
    /// ends, whatever its outcome.
    cancelled: bool,
}

impl Transfers {
    /// Marks the fetch as running and returns what an earlier attempt left.
    fn begin(&self, key: &ContentKey) -> Result<(Option<String>, ChunkRanges), TransferError> {
        let mut partial = self.partial.lock().expect("transfer state lock poisoned");
        let entry = partial.entry(key.clone()).or_insert_with(|| Partial {
            temp: None,
            verified: ChunkRanges::empty(),
            running: false,
            cancelled: false,
        });
        if entry.running {
            return Err(TransferError::Busy);
        }
        entry.running = true;
        Ok((entry.temp.clone(), entry.verified.clone()))
    }

    /// Forgets the progress of the fetch of `content` into `folder_id` and returns the name
    /// of its part file to remove. A running attempt drops both itself when it ends.
    pub(crate) fn cancel(&self, folder_id: &str, content: [u8; 32]) -> Option<String> {
        let mut partial = self.partial.lock().expect("transfer state lock poisoned");
        let key = (folder_id.to_owned(), content);
        let entry = partial.get_mut(&key)?;
        if entry.running {
            entry.cancelled = true;
            return None;
        }
        partial.remove(&key).and_then(|entry| entry.temp)
    }
}

/// Records progress and clears `running` when a fetch ends, however it ends, including when
/// its future is dropped.
struct Attempt<'a> {
    transfers: &'a Transfers,
    folder: FolderHandle,
    key: ContentKey,
    temp: Option<String>,
    verified: ChunkRanges,
    finished: bool,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut partial = self
            .transfers
            .partial
            .lock()
            .expect("transfer state lock poisoned");
        let cancelled = partial.get(&self.key).is_some_and(|entry| entry.cancelled);
        if self.finished || self.temp.is_none() || cancelled {
            partial.remove(&self.key);
        } else {
            partial.insert(
                self.key.clone(),
                Partial {
                    temp: self.temp.take(),
                    verified: std::mem::take(&mut self.verified),
                    running: false,
                    cancelled: false,
                },
            );
        }
        drop(partial);
        if cancelled
            && !self.finished
            && let Some(name) = self.temp.take()
        {
            discard_part_file(self.folder.clone(), name);
        }
    }
}

/// Removes a cancelled fetch's part file on a blocking thread; one left behind goes with the
/// next `clean_temp`.
pub(crate) fn discard_part_file(folder: FolderHandle, name: String) {
    let remove = move || {
        if let Err(error) = folder
            .open_temp(&name)
            .and_then(|temp| folder.discard_temp(temp))
        {
            debug!(name, %error, "removing a cancelled fetch's part file failed");
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(remove)),
        Err(_) => remove(),
    }
}

pub(crate) async fn fetch(
    shared: &Shared,
    conn: &Connection,
    folder_id: &str,
    request: &BlockRequest,
) -> Result<Fetched, TransferError> {
    let folder = shared
        .folder(folder_id)
        .ok_or_else(|| TransferError::UnknownFolder(folder_id.to_owned()))?;
    let key = (folder_id.to_owned(), request.content);
    let (temp_name, verified) = shared.transfers.begin(&key)?;
    let mut attempt = Attempt {
        transfers: &shared.transfers,
        folder: folder.clone(),
        key,
        temp: None,
        verified,
        finished: false,
    };
    let tree = BaoTree::new(request.size, block_size());
    let all = ChunkRanges::from(ChunkNum(0)..tree.chunks());

    let opener = folder.clone();
    let (mut temp, reopened) = blocking(move || open_or_create(&opener, temp_name)).await?;
    if !reopened {
        attempt.verified = ChunkRanges::empty();
    }
    attempt.temp = Some(temp.name().to_owned());
    let resumed_from = byte_count(&attempt.verified, request.size);

    // Each round asks for up to MAX_REQUEST_RANGES of what is missing; a round that verifies
    // nothing ends the fetch.
    loop {
        let missing = &all - &attempt.verified;
        if missing.is_empty() {
            break;
        }
        let ask = first_ranges(&missing, MAX_REQUEST_RANGES);
        let before = attempt.verified.clone();
        temp = fetch_round(conn, folder_id, request, tree, &ask, &mut attempt, temp).await?;
        if attempt.verified == before {
            return Err(TransferError::Incomplete);
        }
    }
    // A failed finish removes or invalidates the part file, so the next attempt starts over.
    attempt.finished = true;
    let content = request.content;
    blocking(move || folder.finish_temp(temp, &content)).await?;
    Ok(Fetched { resumed_from })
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

enum ServeError {
    Refuse(BlocksRefusal),
    Stream(FrameError),
}

/// Answers one block stream; any failure ends only this stream.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    peer: Fingerprint,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let outcome = match read_frame(&mut recv).await {
        Ok(Some(Message::GetBlocks {
            folder,
            content,
            ranges,
        })) => stream_blocks(&shared, peer, &folder, content, &ranges, &mut send).await,
        Ok(_) => Err(ServeError::Refuse(BlocksRefusal::BadRequest)),
        Err(error) => Err(ServeError::Stream(error)),
    };
    let end = match outcome {
        Ok(()) => Message::BlocksEnd,
        Err(ServeError::Refuse(refusal)) => {
            debug!(%peer, %refusal, "refused a block request");
            Message::BlocksRefused(refusal)
        }
        Err(ServeError::Stream(error)) => {
            debug!(%peer, %error, "block stream failed");
            let _ = send.reset(VarInt::from_u32(0));
            return;
        }
    };
    if write_frame(&mut send, &end).await.is_ok() {
        let _ = send.finish();
    }
}

async fn stream_blocks(
    shared: &Shared,
    peer: Fingerprint,
    folder_id: &str,
    content: [u8; 32],
    ranges: &[(u64, u64)],
    send: &mut SendStream,
) -> Result<(), ServeError> {
    use ServeError::Refuse;
    if !shared.may_read(&peer, folder_id) {
        return Err(Refuse(BlocksRefusal::Denied));
    }
    let requested = ranges_from_wire(ranges).ok_or(Refuse(BlocksRefusal::BadRequest))?;
    let (folder, place) = match shared.locate(folder_id, &content) {
        Some((folder, Located::At(place))) => (folder, place),
        Some((_, Located::Fetching)) => return Err(Refuse(BlocksRefusal::Fetching)),
        None => return Err(Refuse(BlocksRefusal::NotFound)),
    };
    let outboard = shared
        .outboards
        .get(folder_id, &folder, &place, content)
        .await
        .map_err(|error| {
            debug!(%error, "loading an outboard to serve");
            Refuse(BlocksRefusal::Unavailable)
        })?
        .ok_or(Refuse(BlocksRefusal::NotFound))?;
    let chunks = outboard.tree.chunks();
    let wanted =
        round_up_to_chunks_groups(requested, block_size()) & ChunkRanges::from(ChunkNum(0)..chunks);
    let file = Arc::new(FolderFile {
        folder,
        path: place.path,
    });
    let mut start = 0;
    while start < chunks.0 {
        let end = start.saturating_add(PIECE_CHUNKS).min(chunks.0);
        let part = &wanted & &ChunkRanges::from(ChunkNum(start)..ChunkNum(end));
        start = end;
        if part.is_empty() {
            continue;
        }
        if !shared.may_read(&peer, folder_id) {
            return Err(Refuse(BlocksRefusal::Denied));
        }
        let encoded = encode_piece(file.clone(), outboard.clone(), part.clone()).await?;
        let frame = Message::Blocks {
            ranges: ranges_to_wire(&part),
            encoded,
        };
        write_frame(send, &frame)
            .await
            .map_err(ServeError::Stream)?;
    }
    Ok(())
}

async fn encode_piece(
    file: Arc<FolderFile>,
    outboard: Arc<PostOrderMemOutboard>,
    part: ChunkRanges,
) -> Result<Vec<u8>, ServeError> {
    blocking(move || {
        let mut encoded = Vec::new();
        encode_ranges_validated(&*file, &*outboard, &part, &mut encoded).map(|()| encoded)
    })
    .await
    .map_err(|error| {
        debug!(%error, "serving a file against its outboard");
        ServeError::Refuse(serve_refusal(&error))
    })
}

/// A file that no longer matches its outboard does not hold that content, so the fetcher stops
/// asking this peer; a read or write failure may pass.
fn serve_refusal(error: &EncodeError) -> BlocksRefusal {
    match error {
        EncodeError::ParentHashMismatch(_)
        | EncodeError::LeafHashMismatch(_)
        | EncodeError::SizeMismatch => BlocksRefusal::NotFound,
        EncodeError::ParentWrite(_) | EncodeError::LeafWrite(_) | EncodeError::Io(_) => {
            BlocksRefusal::Unavailable
        }
    }
}

/// A file in a synced folder, read through storage without following symlinks.
struct FolderFile {
    folder: FolderHandle,
    path: NfcPath,
}

impl ReadAt for FolderFile {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let data = self
            .folder
            .read_range(&self.path, pos, buf.len() as u64)
            .map_err(io::Error::other)?;
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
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
