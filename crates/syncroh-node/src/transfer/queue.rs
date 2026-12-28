// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pieces of one fetch (`pieces.rs`): which wait to be asked for, which are in flight, and
//! which one a peer is asked for next.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

use bao_tree::{ChunkNum, ChunkRanges, blake3};
use syncroh_core::crypto::Fingerprint;
use tokio::time::Instant;

use super::{PIECE_CHUNKS, ranges_to_wire};

/// The most requests for one piece in flight at once, in the endgame.
pub const MAX_COPIES: usize = 2;

/// A piece's number: its offset in [`PIECE_BYTES`](super::PIECE_BYTES).
pub(super) type Piece = u64;

/// The chunks of `piece` in a tree of `chunks` chunks.
pub(super) fn piece_chunks(piece: Piece, chunks: ChunkNum) -> ChunkRanges {
    let start = piece.saturating_mul(PIECE_CHUNKS).min(chunks.0);
    let end = start.saturating_add(PIECE_CHUNKS).min(chunks.0);
    ChunkRanges::from(ChunkNum(start)..ChunkNum(end))
}

/// The pieces `ranges` cover whole, of a tree of `chunks` chunks.
pub(super) fn pieces_within(ranges: &ChunkRanges, chunks: ChunkNum) -> impl Iterator<Item = Piece> {
    runs_within(ranges, chunks).flatten()
}

/// `ranges` without the pieces they cover only in part.
pub(super) fn whole_pieces(ranges: &ChunkRanges, chunks: ChunkNum) -> ChunkRanges {
    let mut whole = ChunkRanges::empty();
    for run in runs_within(ranges, chunks) {
        let end = run.end.saturating_mul(PIECE_CHUNKS).min(chunks.0);
        whole |= ChunkRanges::from(ChunkNum(run.start * PIECE_CHUNKS)..ChunkNum(end));
    }
    whole
}

/// Runs of pieces `ranges` cover whole.
fn runs_within(ranges: &ChunkRanges, chunks: ChunkNum) -> impl Iterator<Item = Range<Piece>> {
    let count = chunks.0.div_ceil(PIECE_CHUNKS);
    ranges_to_wire(ranges)
        .into_iter()
        .map(move |(start, end)| {
            let end = if end >= chunks.0 {
                count
            } else {
                end / PIECE_CHUNKS
            };
            start.div_ceil(PIECE_CHUNKS)..end
        })
        .filter(|run| !run.is_empty())
}

/// A number for a device and a piece that every device computes alike.
fn weight(device: &Fingerprint, piece: Piece) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(device.as_bytes());
    hasher.update(&piece.to_le_bytes());
    let mut weight = [0; 8];
    hasher.finalize_xof().fill(&mut weight);
    u64::from_le_bytes(weight)
}

struct Holder {
    request: u64,
    peer: Fingerprint,
    since: Instant,
}

/// Pieces not asked for yet, and the requests in flight for each other piece not verified yet.
#[derive(Default)]
pub(super) struct PieceQueue {
    pub(super) pending: VecDeque<Piece>,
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

    /// Splits the waiting pieces among the devices fetching the content, `me` and `others`, so
    /// that each asks for different ones: those that fall to `me` come first. The devices agree
    /// on the split without a word, since each piece falls to the one with the highest
    /// [`weight`] for it. A device done with its share goes on with the rest from the end its
    /// owner reaches last.
    pub(super) fn share_out(&mut self, me: &Fingerprint, others: &BTreeSet<Fingerprint>) {
        self.pending.make_contiguous().sort_by_cached_key(|piece| {
            let mine = weight(me, *piece);
            let owner = others
                .iter()
                .map(|other| weight(other, *piece))
                .fold(mine, u64::max);
            if owner == mine {
                (false, mine)
            } else {
                (true, !owner)
            }
        });
    }

    /// The piece to ask next of `peer`, which holds them all: the first one waiting that is
    /// not to be had `elsewhere`, or the first one waiting, or once none waits, the one in
    /// flight longest that `peer` does not hold and that has fewer than [`MAX_COPIES`]
    /// requests.
    pub(super) fn next_for(
        &self,
        peer: &Fingerprint,
        elsewhere: impl Fn(Piece) -> bool,
    ) -> Option<Piece> {
        self.pending
            .iter()
            .find(|piece| !elsewhere(**piece))
            .or_else(|| self.pending.front())
            .copied()
            .or_else(|| self.oldest_in_flight(peer, |_| true))
    }

    /// The piece to ask next of `peer`, which holds only `held`, none of them verified here:
    /// one of those waiting, or once no piece waits, one in flight as in
    /// [`PieceQueue::next_for`].
    pub(super) fn next_among(&self, peer: &Fingerprint, held: &BTreeSet<Piece>) -> Option<Piece> {
        let waiting = held
            .iter()
            .find(|piece| !self.in_flight.contains_key(piece));
        match waiting {
            Some(piece) => Some(*piece),
            None if self.pending.is_empty() => {
                self.oldest_in_flight(peer, |piece| held.contains(&piece))
            }
            None => None,
        }
    }

    fn oldest_in_flight(
        &self,
        peer: &Fingerprint,
        may_ask: impl Fn(Piece) -> bool,
    ) -> Option<Piece> {
        self.in_flight
            .iter()
            .filter(|(piece, holders)| {
                holders.len() < MAX_COPIES
                    && holders.iter().all(|held| held.peer != *peer)
                    && may_ask(**piece)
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
