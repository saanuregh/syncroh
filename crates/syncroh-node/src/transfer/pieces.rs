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
//! A peer that refuses (it does not hold the content or may not serve it), sends data that does
//! not verify, or whose session fails, leaves the fetch; the pieces only it held go back to the
//! front of the queue. Its requests still in flight run on, and what they bring that verifies is
//! kept. Once the queue is empty, an idle peer asks for the piece that has been in flight
//! longest and that it does not hold, up to [`MAX_COPIES`] copies of a piece at once (the
//! endgame). The first copy whose groups verify is written; the other requests for the piece are
//! cancelled, and anything a copy still brings is checked and dropped, never written over data
//! that verified.
//!
//! Devices fetching the same content at the same time share it. Each one serves the pieces it
//! verified (`holding.rs`) and announces them to the folder's other devices ([`Message::Held`]),
//! except to the one a piece came from. A peer that refuses because it is still fetching says
//! which pieces it holds, and for the rest of the attempt is asked only for those it announced,
//! and not again for one it claimed and refused. The devices known to fetch the content split its
//! pieces among them ([`PieceQueue::share_out`]), and peers holding everything are asked first for
//! pieces no other device announced, so that a single holder sends different pieces to different
//! devices rather than the whole file to each.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use bao_tree::io::BaoContentItem;
use bao_tree::io::sync::DecodeResponseIter;
use bao_tree::{BaoTree, ChunkNum, ChunkRanges, TreeNode, blake3};
use iroh::endpoint::Connection;
use syncroh_core::crypto::Fingerprint;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use super::crew::{Crew, Source};
use super::holding::{HashPair, Holding, shares_unfinished};
use super::progress::Attempt;
use super::queue::{Piece, PieceQueue, piece_chunks, pieces_within};
use super::{
    CHUNK_BYTES, FRAME_IDLE_TIMEOUT, MAX_REQUEST_RANGES, PIECE_CHUNKS, TransferError, open_request,
    ranges_from_wire, ranges_to_wire, read_answer,
};
use crate::protocol::{BlocksRefusal, Message};
use crate::storage::{StorageError, TempFile};
use crate::transport::{Shared, blocking};

/// Bytes in one piece: one [`Message::Blocks`] frame, 16 chunk groups.
pub const PIECE_BYTES: u64 = PIECE_CHUNKS * CHUNK_BYTES;
/// The most peers one fetch takes pieces from at once, and as many again that are still
/// fetching the content themselves.
pub const MAX_PEERS_PER_FETCH: usize = 4;
/// The most piece bytes one fetch has asked a peer for and not received yet.
pub const MAX_IN_FLIGHT_PER_PEER: u64 = 4 * PIECE_BYTES;
const PIECES_PER_PEER: usize = (MAX_IN_FLIGHT_PER_PEER / PIECE_BYTES) as usize;

/// How many peers a fetch of `size` bytes is worth: one per piece, at most
/// [`MAX_PEERS_PER_FETCH`]. A file of one piece goes to one peer.
pub(crate) fn peers_for(size: u64) -> usize {
    let pieces = size.div_ceil(PIECE_BYTES).max(1);
    usize::try_from(pieces).map_or(MAX_PEERS_PER_FETCH, |pieces| {
        pieces.min(MAX_PEERS_PER_FETCH)
    })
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
    pub(super) content: [u8; 32],
    pub(super) tree: BaoTree,
    /// What peers may take meanwhile; `None` for a file too large to share unfinished.
    pub(super) holding: Option<Arc<Holding>>,
}

struct Request {
    peer: Fingerprint,
    link: u64,
    piece: Piece,
    /// Asked because the peer announced the piece, not because it is taken to hold all.
    claimed: bool,
    task: AbortHandle,
}

struct Answer {
    request: u64,
    peer: Fingerprint,
    piece: Piece,
    /// Ranges verified in the part file from this request's frames, whoever wrote them.
    verified: ChunkRanges,
    result: Result<(), TransferError>,
}

/// Fetches every piece not verified in `attempt` from the crew's peers into `part`. Ends when
/// all are verified, at the first local storage failure, or once every peer left and their
/// requests still in flight ended, with the last one's error. A peer that leaves gets no new
/// piece, but what its requests in flight bring and verifies is kept. While other devices
/// fetch the content too, the fetch waits for more from them for [`FRAME_IDLE_TIMEOUT`] after
/// the last piece it got; what they only say they hold does not extend that. It does not wait when
/// a peer taken to hold everything left but is still connected, since a new attempt asks that one
/// again.
pub(super) async fn run(
    shared: &Shared,
    job: &Job,
    crew: &mut Crew,
    attempt: &mut Attempt<'_>,
    part: &Arc<PartFile>,
) -> Result<(), TransferError> {
    let chunks = job.tree.chunks();
    let all = ChunkRanges::from(ChunkNum(0)..chunks);
    let mut fetch = Requests {
        job,
        part,
        queue: PieceQueue::new(&(&all - &attempt.verified), chunks),
        tasks: JoinSet::new(),
        open: HashMap::new(),
        last: 0,
    };
    let mut sharing = BTreeSet::new();
    let mut last_piece: Option<Instant> = None;
    loop {
        if sharing != crew.fetching && shares_unfinished(chunks) {
            fetch.queue.share_out(&shared.device, &crew.fetching);
            sharing.clone_from(&crew.fetching);
        }
        fetch.ask(crew, &attempt.verified);
        if fetch.queue.is_done() {
            return Ok(());
        }
        let stuck = crew.active.is_empty() && fetch.open.is_empty();
        let give_up = last_piece
            .filter(|_| crew.may_gain())
            .map_or_else(Instant::now, |at| at + FRAME_IDLE_TIMEOUT);
        if stuck && give_up <= Instant::now() {
            return Err(crew.last_error());
        }
        tokio::select! {
            source = crew.joining.recv(), if crew.open => match source {
                Some(source) => crew.join(source),
                None => crew.open = false,
            },
            Some(news) = attempt.news.next() => {
                for (peer, held) in news {
                    crew.announce(peer, missing_pieces(&held, &attempt.verified, chunks));
                }
            }
            () = tokio::time::sleep_until(give_up), if stuck => {}
            joined = fetch.tasks.join_next(), if !fetch.tasks.is_empty() => {
                let answer = match joined {
                    Some(Ok(answer)) => answer,
                    Some(Err(error)) if error.is_cancelled() => continue,
                    Some(Err(error)) => std::panic::resume_unwind(error.into_panic()),
                    None => return Err(TransferError::Incomplete),
                };
                if fetch.settle(shared, answer, crew, attempt)? {
                    last_piece = Some(Instant::now());
                }
            }
        }
    }
}

/// The pieces `held` covers whole that `verified` does not.
fn missing_pieces(
    held: &ChunkRanges,
    verified: &ChunkRanges,
    chunks: ChunkNum,
) -> impl Iterator<Item = Piece> {
    pieces_within(held, chunks)
        .filter(move |piece| !verified.is_superset(&piece_chunks(*piece, chunks)))
}

/// The pieces of one attempt and the requests open for them.
struct Requests<'a> {
    job: &'a Job,
    part: &'a Arc<PartFile>,
    queue: PieceQueue,
    tasks: JoinSet<Answer>,
    open: HashMap<u64, Request>,
    last: u64,
}

impl Requests<'_> {
    /// Asks each peer for pieces until it has [`PIECES_PER_PEER`] in flight: first the peers
    /// still fetching the content themselves, at most [`MAX_PEERS_PER_FETCH`] of them, for
    /// what they announced, then those that hold everything.
    fn ask(&mut self, crew: &Crew, verified: &ChunkRanges) {
        for source in crew.partial.values() {
            let others = crew.partial.values();
            let busy = others.filter(|other| self.in_flight(other) > 0).count();
            if self.in_flight(source) == 0 && busy >= MAX_PEERS_PER_FETCH {
                continue;
            }
            let Some(held) = crew.announced_by(&source.peer) else {
                continue;
            };
            self.ask_peer(source, true, verified, |queue| {
                queue.next_among(&source.peer, held).filter(|piece| {
                    !verified.is_superset(&piece_chunks(*piece, self.job.tree.chunks()))
                })
            });
        }
        for source in crew.active.values() {
            self.ask_peer(source, false, verified, |queue| {
                queue.next_for(&source.peer, |piece| crew.is_announced(piece))
            });
        }
    }

    /// Takes in what one request brought: a piece now verified is served to others from here on
    /// and announced to them, and a peer that failed or refused leaves. Returns whether the
    /// request completed a piece; fails on a local storage failure only.
    fn settle(
        &mut self,
        shared: &Shared,
        answer: Answer,
        crew: &mut Crew,
        attempt: &mut Attempt<'_>,
    ) -> Result<bool, TransferError> {
        let chunks = self.job.tree.chunks();
        let request = self.open.remove(&answer.request);
        if request.is_some() {
            self.queue.release(answer.piece, answer.request);
        }
        let piece = piece_chunks(answer.piece, chunks);
        let before = attempt.verified.is_superset(&piece);
        attempt.verified |= answer.verified;
        let completed = !before && attempt.verified.is_superset(&piece);
        if completed {
            self.complete(answer.piece);
            crew.complete(answer.piece);
            if let Some(holding) = &self.job.holding
                && holding.add(&piece)
            {
                let (folder, content) = (&self.job.folder_id, self.job.content);
                shared.announce_held(folder, content, &piece, Some(&answer.peer));
            }
        }
        let error = match answer.result {
            Ok(()) => return Ok(completed),
            Err(error @ TransferError::Storage(_)) => return Err(error),
            Err(error) => error,
        };
        // A request of a session the peer has since replaced fails alone.
        let Some(request) = request.filter(|request| {
            crew.source(&request.peer)
                .is_some_and(|source| source.link == request.link)
        }) else {
            return Ok(completed);
        };
        let held = match &error {
            TransferError::StillFetching { held } => {
                missing_pieces(held, &attempt.verified, chunks).collect()
            }
            TransferError::Refused(BlocksRefusal::NotFound) => BTreeSet::new(),
            _ => {
                self.queue.drop_peer(&answer.peer);
                crew.leave(answer.peer, error);
                return Ok(completed);
            }
        };
        crew.lacks(answer.peer, answer.piece, request.claimed, held, error);
        Ok(completed)
    }

    fn in_flight(&self, source: &Source) -> usize {
        self.open
            .values()
            .filter(|request| request.peer == source.peer && request.link == source.link)
            .count()
    }

    fn ask_peer(
        &mut self,
        source: &Source,
        claimed: bool,
        verified: &ChunkRanges,
        next: impl Fn(&PieceQueue) -> Option<Piece>,
    ) {
        while self.in_flight(source) < PIECES_PER_PEER {
            let Some(piece) = next(&self.queue) else {
                return;
            };
            let ask = &piece_chunks(piece, self.job.tree.chunks()) - verified;
            if ask.is_empty() {
                self.complete(piece);
                continue;
            }
            self.last += 1;
            let (request, peer) = (self.last, source.peer);
            self.queue.start(piece, request, peer, Instant::now());
            let fetch = request_piece(self.job.clone(), source.clone(), ask, self.part.clone());
            let task = self.tasks.spawn(async move {
                let (verified, result) = fetch.await;
                Answer {
                    request,
                    peer,
                    piece,
                    verified,
                    result,
                }
            });
            self.open.insert(
                request,
                Request {
                    peer,
                    link: source.link,
                    piece,
                    claimed,
                    task,
                },
            );
        }
    }

    /// `piece` is verified: it leaves the queue, and its requests still open are cancelled.
    fn complete(&mut self, piece: Piece) {
        self.queue.complete(piece);
        self.open.retain(|_, request| {
            let done = request.piece == piece;
            if done {
                request.task.abort();
            }
            !done
        });
    }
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
    let result = stream_piece(&job, &source.conn, &ask, &part, &mut verified).await;
    (verified, result)
}

async fn stream_piece(
    job: &Job,
    conn: &Connection,
    ask: &ChunkRanges,
    part: &Arc<PartFile>,
    verified: &mut ChunkRanges,
) -> Result<(), TransferError> {
    let get = Message::GetBlocks {
        folder: job.folder_id.clone(),
        content: job.content,
        ranges: ranges_to_wire(ask),
    };
    let (_send, mut recv) = open_request(conn, &get).await?;
    let mut received = ChunkRanges::empty();
    let mut held = ChunkRanges::empty();
    // More messages than the pieces of the file could fill are no honest answer.
    let mut held_left = job.tree.chunks().0 / PIECE_CHUNKS / MAX_REQUEST_RANGES as u64 + 1;
    loop {
        match read_answer(&mut recv).await? {
            Some(Message::Blocks { ranges, encoded }) => {
                let ranges = ranges_from_wire(&ranges)
                    .ok_or(TransferError::Unexpected("malformed block ranges"))?;
                if ranges.is_empty() || !(ask - &received).is_superset(&ranges) {
                    return Err(TransferError::Unrequested);
                }
                let (part, job, frame) = (part.clone(), job.clone(), ranges);
                let (written, result, frame) = blocking(move || {
                    let (written, result) = decode_into(&part, &job, &frame, &encoded);
                    (written, result, frame)
                })
                .await;
                *verified |= written;
                result?;
                received |= frame;
            }
            Some(Message::BlocksEnd) if received.is_superset(ask) => return Ok(()),
            Some(Message::BlocksEnd) | None => return Err(TransferError::Incomplete),
            Some(Message::Held {
                content, ranges, ..
            }) if content == job.content && held_left > 0 => {
                held_left -= 1;
                held |= ranges_from_wire(&ranges)
                    .ok_or(TransferError::Unexpected("malformed held ranges"))?;
            }
            Some(Message::BlocksRefused(BlocksRefusal::Fetching)) => {
                return Err(TransferError::StillFetching { held });
            }
            Some(Message::BlocksRefused(refusal)) => return Err(TransferError::Refused(refusal)),
            Some(_) => return Err(TransferError::Unexpected("expected blocks")),
        }
    }
}

/// Decodes one frame, writing each group that verifies unless it is verified in the part file
/// already, and keeping the hash pairs that verify for peers that take the piece from here.
/// Returns the ranges verified there from this frame, also when a later group failed.
fn decode_into(
    part: &PartFile,
    job: &Job,
    ranges: &ChunkRanges,
    encoded: &[u8],
) -> (ChunkRanges, Result<(), TransferError>) {
    let mut pairs = Vec::new();
    let decoded = decode_groups(part, job, ranges, encoded, &mut pairs);
    if let Some(holding) = &job.holding {
        holding.save_pairs(&pairs);
    }
    decoded
}

fn decode_groups(
    part: &PartFile,
    job: &Job,
    ranges: &ChunkRanges,
    encoded: &[u8],
    pairs: &mut Vec<(TreeNode, HashPair)>,
) -> (ChunkRanges, Result<(), TransferError>) {
    let mut verified = ChunkRanges::empty();
    let root = blake3::Hash::from_bytes(job.content);
    for item in DecodeResponseIter::new(root, job.tree, encoded, ranges) {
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
            Ok(BaoContentItem::Parent(parent)) => pairs.push((parent.node, parent.pair)),
            Err(error) => return (verified, Err(TransferError::Corrupt(error))),
        }
    }
    (verified, Ok(()))
}

#[cfg(test)]
mod tests;
