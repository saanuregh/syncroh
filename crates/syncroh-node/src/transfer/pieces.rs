// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multi-peer piece fetch (M4 decision 5).
//!
//! What a fetch still misses is cut into pieces of [`PIECE_BYTES`], aligned as the server
//! frames them, so each piece comes as one [`Message::Blocks`] frame. The pieces wait in one
//! queue ([`PieceQueue`]); every peer taking part ([`Crew`]) keeps up to
//! [`MAX_IN_FLIGHT_PER_PEER`] of them in flight, each on a block stream of its own, which stays
//! within the streams a server serves at once. All of them write into one part file
//! ([`PartFile`]).
//!
//! A peer that refuses (it does not hold the content, is fetching it itself, or may not serve
//! it), sends data that does not verify, or whose session fails, leaves the fetch; the pieces
//! only it held go back to the front of the queue. Its requests still in flight run on, and
//! what they bring that verifies is kept. Once the queue is empty, an idle peer asks
//! for the piece that has been in flight longest and that it does not hold, up to
//! [`MAX_COPIES`] copies of a piece at once (the endgame). The first copy whose groups verify
//! is written; the other requests for the piece are cancelled, and anything a copy still
//! brings is checked and dropped, never written over data that verified.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use bao_tree::io::BaoContentItem;
use bao_tree::io::sync::DecodeResponseIter;
use bao_tree::{BaoTree, ChunkNum, ChunkRanges, blake3};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::paths::NfcPath;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use super::crew::{Crew, Source};
use super::progress::Attempt;
use super::{
    CHUNK_BYTES, PIECE_CHUNKS, TransferError, open_request, ranges_from_wire, ranges_to_wire,
    read_answer,
};
use crate::protocol::Message;
use crate::storage::{StorageError, TempFile};
use crate::transport::blocking;

/// Bytes in one piece: one [`Message::Blocks`] frame, 16 chunk groups.
pub const PIECE_BYTES: u64 = PIECE_CHUNKS * CHUNK_BYTES;
/// The most peers one fetch takes pieces from at once.
pub const MAX_PEERS_PER_FETCH: usize = 4;
/// The most piece bytes one fetch has asked a peer for and not received yet.
pub const MAX_IN_FLIGHT_PER_PEER: u64 = 4 * PIECE_BYTES;
const PIECES_PER_PEER: usize = (MAX_IN_FLIGHT_PER_PEER / PIECE_BYTES) as usize;
/// The most requests for one piece in flight at once, in the endgame.
pub const MAX_COPIES: usize = 2;

/// How many peers a fetch of `size` bytes is worth: one per piece, at most
/// [`MAX_PEERS_PER_FETCH`]. A file of one piece goes to one peer.
pub(crate) fn peers_for(size: u64) -> usize {
    let pieces = size.div_ceil(PIECE_BYTES).max(1);
    usize::try_from(pieces).map_or(MAX_PEERS_PER_FETCH, |pieces| {
        pieces.min(MAX_PEERS_PER_FETCH)
    })
}

type Piece = u64;

/// The chunks of `piece` in a tree of `chunks` chunks.
fn piece_chunks(piece: Piece, chunks: ChunkNum) -> ChunkRanges {
    let start = piece.saturating_mul(PIECE_CHUNKS).min(chunks.0);
    let end = start.saturating_add(PIECE_CHUNKS).min(chunks.0);
    ChunkRanges::from(ChunkNum(start)..ChunkNum(end))
}

struct Holder {
    request: u64,
    peer: Fingerprint,
    since: Instant,
}

/// Pieces not asked for yet, and the requests in flight for each other piece not verified yet.
#[derive(Default)]
pub(super) struct PieceQueue {
    pending: VecDeque<Piece>,
    in_flight: BTreeMap<Piece, Vec<Holder>>,
}

impl PieceQueue {
    /// Every piece of a tree of `chunks` chunks that overlaps `missing`, in order.
    pub(super) fn new(missing: &ChunkRanges, chunks: ChunkNum) -> PieceQueue {
        let pending = (0..chunks.0.div_ceil(PIECE_CHUNKS))
            .filter(|piece| !(&piece_chunks(*piece, chunks) & missing).is_empty())
            .collect();
        PieceQueue {
            pending,
            in_flight: BTreeMap::new(),
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.pending.is_empty() && self.in_flight.is_empty()
    }

    /// The piece `peer` should ask for next: the first one waiting, or once none waits, the
    /// one in flight longest that `peer` does not hold and that has fewer than
    /// [`MAX_COPIES`] requests.
    pub(super) fn next_for(&self, peer: &Fingerprint) -> Option<Piece> {
        if let Some(piece) = self.pending.front() {
            return Some(*piece);
        }
        self.in_flight
            .iter()
            .filter(|(_, holders)| {
                holders.len() < MAX_COPIES && holders.iter().all(|held| held.peer != *peer)
            })
            .min_by_key(|(_, holders)| holders.iter().map(|held| held.since).min())
            .map(|(piece, _)| *piece)
    }

    pub(super) fn start(&mut self, piece: Piece, request: u64, peer: Fingerprint, now: Instant) {
        self.pending.retain(|waiting| *waiting != piece);
        self.in_flight.entry(piece).or_default().push(Holder {
            request,
            peer,
            since: now,
        });
    }

    /// `request` for `piece` ended; a piece nobody holds any more waits again, first.
    pub(super) fn release(&mut self, piece: Piece, request: u64) {
        let Some(holders) = self.in_flight.get_mut(&piece) else {
            return;
        };
        holders.retain(|held| held.request != request);
        if holders.is_empty() {
            self.in_flight.remove(&piece);
            self.pending.push_front(piece);
        }
    }

    /// `piece` is verified: it leaves the queue.
    pub(super) fn complete(&mut self, piece: Piece) {
        self.pending.retain(|waiting| *waiting != piece);
        self.in_flight.remove(&piece);
    }

    /// `peer` left: it holds no piece any more, and those nobody else holds wait again, first.
    pub(super) fn drop_peer(&mut self, peer: &Fingerprint) {
        let mut orphaned = Vec::new();
        for (piece, holders) in &mut self.in_flight {
            holders.retain(|held| held.peer != *peer);
            if holders.is_empty() {
                orphaned.push(*piece);
            }
        }
        for piece in orphaned.into_iter().rev() {
            self.in_flight.remove(&piece);
            self.pending.push_front(piece);
        }
    }
}

/// The part file one fetch writes into, and the ranges verified there. Locked only on
/// blocking threads.
pub(super) struct PartFile {
    state: Mutex<PartState>,
}

struct PartState {
    /// `None` once taken to be finished: nothing is written after that.
    temp: Option<TempFile>,
    verified: ChunkRanges,
}

impl PartFile {
    pub(super) fn new(temp: TempFile, verified: ChunkRanges) -> PartFile {
        PartFile {
            state: Mutex::new(PartState {
                temp: Some(temp),
                verified,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PartState> {
        self.state.lock().expect("part file lock poisoned")
    }

    /// Writes the verified `data` at `offset`, which covers `range`, except what is verified
    /// there already, and records it. Returns whether `range` is verified in the file now;
    /// once the file was taken, writes nothing and returns whether it was verified before.
    fn write_verified(
        &self,
        offset: u64,
        data: &[u8],
        range: &ChunkRanges,
    ) -> Result<bool, StorageError> {
        let mut guard = self.lock();
        let state = &mut *guard;
        let Some(temp) = state.temp.as_mut() else {
            return Ok(state.verified.is_superset(range));
        };
        let end = offset + data.len() as u64;
        for (first, last) in ranges_to_wire(&(range - &state.verified)) {
            let from = first.saturating_mul(CHUNK_BYTES).max(offset);
            let to = last.saturating_mul(CHUNK_BYTES).min(end);
            let slice = usize::try_from(from - offset)
                .ok()
                .zip(usize::try_from(to - offset).ok());
            // `data` covers `range`, so this only skips if that ever stops holding; the part
            // skipped then stays unverified and is asked for again.
            let Some(bytes) = slice.and_then(|(from, to)| data.get(from..to)) else {
                continue;
            };
            temp.write_at(from, bytes)?;
            state.verified |= ChunkRanges::from(ChunkNum(first)..ChunkNum(last));
        }
        Ok(state.verified.is_superset(range))
    }

    /// Takes the file out to finish it; nothing is written into it after this.
    pub(super) fn take(&self) -> Option<TempFile> {
        self.lock().temp.take()
    }
}

/// What one content's fetch needs to ask for and check pieces.
#[derive(Clone)]
pub(super) struct Job {
    pub(super) folder_id: String,
    /// Where the requester's index holds the content; named in requests on `syncroh/4`.
    pub(super) path: NfcPath,
    pub(super) content: [u8; 32],
    pub(super) tree: BaoTree,
}

struct Request {
    peer: Fingerprint,
    link: u64,
    piece: Piece,
    task: AbortHandle,
}

struct Answer {
    request: u64,
    piece: Piece,
    /// Ranges verified in the part file from this request's frames, whoever wrote them.
    verified: ChunkRanges,
    result: Result<(), TransferError>,
}

/// Fetches every piece not verified in `attempt` from the crew's peers into `part`. Ends when
/// all are verified, at the first local storage failure, or once every peer left and their
/// requests still in flight ended, with the last one's error. A peer that leaves gets no new
/// piece, but what its requests in flight bring and verifies is kept.
pub(super) async fn run(
    job: &Job,
    crew: &mut Crew,
    attempt: &mut Attempt<'_>,
    part: &Arc<PartFile>,
) -> Result<(), TransferError> {
    let chunks = job.tree.chunks();
    let all = ChunkRanges::from(ChunkNum(0)..chunks);
    let mut queue = PieceQueue::new(&(&all - &attempt.verified), chunks);
    let mut tasks = JoinSet::new();
    let mut requests: HashMap<u64, Request> = HashMap::new();
    let mut next_request = 0u64;
    loop {
        for (peer, source) in &crew.active {
            loop {
                let held = requests
                    .values()
                    .filter(|r| r.peer == *peer && r.link == source.link)
                    .count();
                if held >= PIECES_PER_PEER {
                    break;
                }
                let Some(piece) = queue.next_for(peer) else {
                    break;
                };
                let ask = &piece_chunks(piece, chunks) - &attempt.verified;
                if ask.is_empty() {
                    queue.complete(piece);
                    abort_piece(&mut requests, piece);
                    continue;
                }
                next_request += 1;
                queue.start(piece, next_request, *peer, Instant::now());
                let request = next_request;
                let fetch = request_piece(job.clone(), source.clone(), ask, part.clone());
                let task = tasks.spawn(async move {
                    let (verified, result) = fetch.await;
                    Answer {
                        request,
                        piece,
                        verified,
                        result,
                    }
                });
                requests.insert(
                    request,
                    Request {
                        peer: *peer,
                        link: source.link,
                        piece,
                        task,
                    },
                );
            }
        }
        if queue.is_done() {
            return Ok(());
        }
        if crew.active.is_empty() && requests.is_empty() {
            return Err(crew.last_error());
        }
        tokio::select! {
            source = crew.joining.recv(), if crew.open => match source {
                Some(source) => crew.join(source),
                None => crew.open = false,
            },
            joined = tasks.join_next() => {
                let answer = match joined {
                    Some(Ok(answer)) => answer,
                    Some(Err(error)) if error.is_cancelled() => continue,
                    Some(Err(error)) => std::panic::resume_unwind(error.into_panic()),
                    None => return Err(TransferError::Incomplete),
                };
                attempt.verified |= answer.verified;
                let request = requests.remove(&answer.request);
                if request.is_some() {
                    queue.release(answer.piece, answer.request);
                }
                if attempt.verified.is_superset(&piece_chunks(answer.piece, chunks)) {
                    queue.complete(answer.piece);
                    abort_piece(&mut requests, answer.piece);
                }
                match answer.result {
                    Ok(()) => {}
                    Err(error @ TransferError::Storage(_)) => return Err(error),
                    Err(error) => {
                        // A request of a session the peer has since replaced fails alone.
                        let Some(request) = request.filter(|request| {
                            crew.active
                                .get(&request.peer)
                                .is_some_and(|source| source.link == request.link)
                        }) else {
                            continue;
                        };
                        queue.drop_peer(&request.peer);
                        crew.leave(request.peer, error);
                    }
                }
            }
        }
    }
}

/// Cancels every request still in flight for `piece`, which verified.
fn abort_piece(requests: &mut HashMap<u64, Request>, piece: Piece) {
    requests.retain(|_, request| {
        let done = request.piece == piece;
        if done {
            request.task.abort();
        }
        !done
    });
}

/// One block stream for one piece: asks for `ask` and writes what verifies. Returns the
/// ranges verified in the part file from what arrived, also when it failed later.
async fn request_piece(
    job: Job,
    source: Source,
    ask: ChunkRanges,
    part: Arc<PartFile>,
) -> (ChunkRanges, Result<(), TransferError>) {
    let mut verified = ChunkRanges::empty();
    let Ok(_permit) = source.streams.acquire().await else {
        return (
            verified,
            Err(TransferError::Unexpected("block stream permits closed")),
        );
    };
    let result = stream_piece(&job, &source, &ask, &part, &mut verified).await;
    (verified, result)
}

async fn stream_piece(
    job: &Job,
    source: &Source,
    ask: &ChunkRanges,
    part: &Arc<PartFile>,
    verified: &mut ChunkRanges,
) -> Result<(), TransferError> {
    let (folder, content, ranges) = (job.folder_id.clone(), job.content, ranges_to_wire(ask));
    let get = if source.version.names_paths() {
        Message::GetPathBlocks {
            folder,
            path: job.path.clone(),
            content,
            ranges,
        }
    } else {
        Message::GetBlocks {
            folder,
            content,
            ranges,
        }
    };
    let (_send, mut recv) = open_request(&source.conn, &get).await?;
    let mut received = ChunkRanges::empty();
    loop {
        match read_answer(&mut recv).await? {
            Some(Message::Blocks { ranges, encoded }) => {
                let ranges = ranges_from_wire(&ranges)
                    .ok_or(TransferError::Unexpected("malformed block ranges"))?;
                if ranges.is_empty() || !(ask - &received).is_superset(&ranges) {
                    return Err(TransferError::Unrequested);
                }
                let (part, content, tree, frame) = (part.clone(), job.content, job.tree, ranges);
                let (written, result, frame) = blocking(move || {
                    let (written, result) = decode_into(&part, content, tree, &frame, &encoded);
                    (written, result, frame)
                })
                .await;
                *verified |= written;
                result?;
                received |= frame;
            }
            Some(Message::BlocksEnd) if received.is_superset(ask) => return Ok(()),
            Some(Message::BlocksEnd) | None => return Err(TransferError::Incomplete),
            Some(Message::BlocksRefused(refusal)) => return Err(TransferError::Refused(refusal)),
            Some(_) => return Err(TransferError::Unexpected("expected blocks")),
        }
    }
}

/// Decodes one frame, writing each group that verifies unless it is verified in the part file
/// already. Returns the ranges verified there from this frame, also when a later group failed.
fn decode_into(
    part: &PartFile,
    content: [u8; 32],
    tree: BaoTree,
    ranges: &ChunkRanges,
    encoded: &[u8],
) -> (ChunkRanges, Result<(), TransferError>) {
    let mut verified = ChunkRanges::empty();
    let root = blake3::Hash::from_bytes(content);
    for item in DecodeResponseIter::new(root, tree, encoded, ranges) {
        match item {
            Ok(BaoContentItem::Leaf(leaf)) => {
                let end = leaf.offset + leaf.data.len() as u64;
                let range = ChunkRanges::from(
                    ChunkNum(leaf.offset / CHUNK_BYTES)..ChunkNum(end.div_ceil(CHUNK_BYTES)),
                );
                match part.write_verified(leaf.offset, &leaf.data, &range) {
                    Ok(true) => verified |= range,
                    Ok(false) => {}
                    Err(error) => return (verified, Err(error.into())),
                }
            }
            Ok(BaoContentItem::Parent(_)) => {}
            Err(error) => return (verified, Err(TransferError::Corrupt(error))),
        }
    }
    (verified, Ok(()))
}

#[cfg(test)]
mod tests;
