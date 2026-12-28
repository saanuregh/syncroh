// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The peers one fetch attempt takes pieces from (`pieces.rs`), and what became of those that
//! left it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use iroh::endpoint::Connection;
use syncroh_core::crypto::Fingerprint;
use tokio::sync::{Semaphore, mpsc};
use tracing::debug;

use super::TransferError;
use super::pieces::MAX_PEERS_PER_FETCH;
use super::queue::Piece;
use crate::protocol::{BlocksRefusal, Version};

/// A session a fetch may take pieces from.
#[derive(Clone)]
pub(crate) struct Source {
    pub(crate) peer: Fingerprint,
    /// Tells the peer's sessions apart, so one that replaced a failed one may join.
    pub(crate) link: u64,
    pub(crate) conn: Connection,
    pub(crate) version: Version,
    /// Permits for the block streams open on `conn`, shared by every fetch using it.
    pub(crate) streams: Arc<Semaphore>,
}

/// Why a fetch attempt failed: the last peer's error, or a local one, and every peer that
/// answered it does not hold the content.
#[derive(Debug)]
pub(crate) struct FetchFailed {
    pub(crate) error: TransferError,
    pub(crate) peer: Option<Fingerprint>,
    pub(crate) not_found: Vec<Fingerprint>,
}

/// The peers of one fetch attempt: those taking pieces, and what became of those that left.
pub(super) struct Crew {
    /// Peers taken to hold all of the content until they answer otherwise.
    pub(super) active: BTreeMap<Fingerprint, Source>,
    /// Peers that answered that they do not hold the content, or not all of it yet: each is
    /// asked only for pieces it announced, and takes no place in `active`.
    pub(super) partial: BTreeMap<Fingerprint, Source>,
    /// The pieces still missing here that peers announced.
    announced: BTreeMap<Fingerprint, BTreeSet<Piece>>,
    /// Pieces a peer said it holds and refused all the same: it is not asked for them again.
    broken: BTreeSet<(Fingerprint, Piece)>,
    /// Peers known to be fetching the content too.
    pub(super) fetching: BTreeSet<Fingerprint>,
    /// Left after an answer about the content (refused, or data that does not verify): not
    /// asked again in this attempt.
    refused: BTreeSet<Fingerprint>,
    /// Left when this session failed; a later session with the peer may join.
    lost: BTreeMap<Fingerprint, u64>,
    /// The connections of those that left so and were taken to hold all of the content.
    lost_holders: Vec<Connection>,
    pub(super) not_found: Vec<Fingerprint>,
    /// Sessions handed over while `active` was full, in the order they came; one takes the
    /// place of each peer that leaves.
    waiting: VecDeque<Source>,
    /// How many peers are active at once.
    limit: usize,
    /// The peer that left last, or the one the attempt ended to wait for; and the error of the
    /// one that left, until [`Crew::last_error`] takes it.
    pub(super) last_peer: Option<Fingerprint>,
    last_error: Option<TransferError>,
    pub(super) joining: mpsc::UnboundedReceiver<Source>,
    /// False once `joining` closed.
    pub(super) open: bool,
}

impl Crew {
    pub(super) fn new(joining: mpsc::UnboundedReceiver<Source>, limit: usize) -> Crew {
        let mut crew = Crew {
            active: BTreeMap::new(),
            partial: BTreeMap::new(),
            announced: BTreeMap::new(),
            broken: BTreeSet::new(),
            fetching: BTreeSet::new(),
            refused: BTreeSet::new(),
            lost: BTreeMap::new(),
            lost_holders: Vec::new(),
            not_found: Vec::new(),
            waiting: VecDeque::new(),
            limit: limit.clamp(1, MAX_PEERS_PER_FETCH),
            last_peer: None,
            last_error: None,
            joining,
            open: true,
        };
        while let Ok(source) = crew.joining.try_recv() {
            crew.join(source);
        }
        crew
    }

    /// Waits for a first peer when none was there at the start.
    pub(super) async fn wait_for_one(&mut self) {
        while self.active.is_empty() && self.open {
            match self.joining.recv().await {
                Some(source) => self.join(source),
                None => self.open = false,
            }
        }
    }

    pub(super) fn join(&mut self, source: Source) {
        let peer = source.peer;
        if self.refused.contains(&peer) || self.lost.get(&peer) == Some(&source.link) {
            return;
        }
        if let Some(known) = self.partial.get(&peer) {
            if known.link == source.link {
                return;
            }
            // A new session: the peer may hold more by now, so it is asked afresh.
            self.partial.remove(&peer);
            self.announced.remove(&peer);
            self.not_found.retain(|other| *other != peer);
        }
        if !self.active.contains_key(&peer) && self.active.len() >= self.limit {
            if self
                .announced_by(&peer)
                .is_some_and(|pieces| !pieces.is_empty())
            {
                self.lost.remove(&peer);
                self.partial.insert(peer, source);
                return;
            }
            self.waiting.retain(|waiting| waiting.peer != peer);
            self.waiting.push_back(source);
            return;
        }
        self.lost.remove(&peer);
        self.active.insert(peer, source);
    }

    /// Lets the first waiting session that may still join take a free place.
    fn take_waiting(&mut self) {
        while self.active.len() < self.limit {
            let Some(source) = self.waiting.pop_front() else {
                return;
            };
            self.join(source);
        }
    }

    /// The peers to ask for the content's outboard: those on `syncroh/3` or later. Those that
    /// wait for a place come last, since all others may be fetching the content themselves.
    pub(super) fn outboard_sources(&self) -> Vec<Source> {
        self.active
            .values()
            .chain(&self.waiting)
            .filter(|source| source.version.has_outboards())
            .cloned()
            .collect()
    }

    /// The session pieces may be asked from `peer` on.
    pub(super) fn source(&self, peer: &Fingerprint) -> Option<&Source> {
        self.active.get(peer).or_else(|| self.partial.get(peer))
    }

    /// `peer`, which still fetches the content itself, holds `pieces`, all missing here. One
    /// that waited for a place can be asked for them at once.
    pub(super) fn announce(&mut self, peer: Fingerprint, pieces: impl IntoIterator<Item = Piece>) {
        let pieces: BTreeSet<Piece> = pieces
            .into_iter()
            .filter(|piece| !self.broken.contains(&(peer, *piece)))
            .collect();
        if self.refused.contains(&peer) || pieces.is_empty() {
            return;
        }
        self.announced.entry(peer).or_default().extend(pieces);
        self.fetching.insert(peer);
        self.not_found.retain(|other| *other != peer);
        if let Some(at) = self.waiting.iter().position(|source| source.peer == peer)
            && let Some(source) = self.waiting.remove(at)
        {
            self.partial.insert(peer, source);
        }
    }

    /// The pieces missing here that `peer` announced.
    pub(super) fn announced_by(&self, peer: &Fingerprint) -> Option<&BTreeSet<Piece>> {
        self.announced.get(peer)
    }

    /// Whether a peer still fetching the content announced `piece`.
    pub(super) fn is_announced(&self, piece: Piece) -> bool {
        self.announced
            .iter()
            .any(|(peer, pieces)| self.partial.contains_key(peer) && pieces.contains(&piece))
    }

    /// `piece` is verified here: nobody is asked for it any more.
    pub(super) fn complete(&mut self, piece: Piece) {
        for pieces in self.announced.values_mut() {
            pieces.remove(&piece);
        }
    }

    /// `peer` does not hold `piece`: it answered `error`, that it does not know the content or
    /// is still fetching it, and that it holds `held` of the pieces missing here. From now on
    /// it is asked only for pieces it announced. Announcements that came meanwhile may be newer
    /// than this answer and stay, unless the peer was asked because it `claimed` the piece and
    /// now does not even know the content. A piece it claimed and refused is not asked of it again
    /// in this attempt, so false claims cost at most one request for each piece.
    pub(super) fn lacks(
        &mut self,
        peer: Fingerprint,
        piece: Piece,
        claimed: bool,
        mut held: BTreeSet<Piece>,
        error: TransferError,
    ) {
        let Some(source) = self
            .active
            .remove(&peer)
            .or_else(|| self.partial.remove(&peer))
        else {
            return;
        };
        self.partial.insert(peer, source);
        if claimed || held.contains(&piece) {
            self.broken.insert((peer, piece));
        }
        let not_found = matches!(error, TransferError::Refused(BlocksRefusal::NotFound));
        let announced = self.announced.remove(&peer).unwrap_or_default();
        if !(claimed && not_found) {
            held.extend(announced);
        }
        held.retain(|piece| !self.broken.contains(&(peer, *piece)));
        if not_found && held.is_empty() {
            self.fetching.remove(&peer);
            if !self.not_found.contains(&peer) {
                self.not_found.push(peer);
            }
        } else {
            self.fetching.insert(peer);
        }
        self.announced.insert(peer, held);
        self.left(peer, error);
    }

    /// `peer` is not asked any more, or, when only its session failed, not before a new one.
    pub(super) fn leave(&mut self, peer: Fingerprint, error: TransferError) {
        let active = self.active.remove(&peer);
        let holds_all = active.is_some() && !self.fetching.contains(&peer);
        let Some(source) = active.or_else(|| self.partial.remove(&peer)) else {
            return;
        };
        self.announced.remove(&peer);
        self.fetching.remove(&peer);
        match &error {
            TransferError::Refused(_)
            | TransferError::Corrupt(_)
            | TransferError::Unrequested
            | TransferError::Unexpected(_) => {
                self.refused.insert(peer);
            }
            _ => {
                self.lost.insert(peer, source.link);
                if holds_all {
                    self.lost_holders.push(source.conn);
                }
            }
        }
        self.left(peer, error);
    }

    /// `peer` left, or is asked only for what it announces from now on, because of `error`. The
    /// next waiting session takes a place it gave up.
    fn left(&mut self, peer: Fingerprint, error: TransferError) {
        debug!(%peer, error = %crate::text::error_chain(&error), "a peer left the fetch");
        self.last_peer = Some(peer);
        self.last_error = Some(error);
        self.take_waiting();
    }

    /// Whether an attempt with nobody left to ask may still get more by waiting: some device is
    /// fetching the content, and a new attempt would find no better peer: none was turned away,
    /// and no holder is still connected though its stream failed.
    pub(super) fn may_gain(&self) -> bool {
        let connected = |holder: &Connection| holder.close_reason().is_none();
        !self.fetching.is_empty()
            && self.refused.is_empty()
            && !self.lost_holders.iter().any(connected)
    }

    /// The error that ended the attempt once every peer left.
    pub(super) fn last_error(&mut self) -> TransferError {
        self.last_error.take().unwrap_or(TransferError::Incomplete)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_peer::TestPeer;
    use super::*;

    /// A holder whose stream failed is asked again by the next attempt, so this one does not go
    /// on with what slower devices still fetch; unless its connection is gone too. One of those
    /// slower devices failing changes nothing for the others, nor does one without the content.
    #[tokio::test]
    async fn a_holder_still_connected_ends_the_wait() {
        let holder = TestPeer::connect(1).await;
        let slow = [TestPeer::connect(2).await, TestPeer::connect(3).await];
        let without = TestPeer::connect(4).await;
        let mut crew = Crew::new(mpsc::unbounded_channel().1, 4);
        crew.join(holder.source.clone());
        for slow in &slow {
            crew.join(slow.source.clone());
            let held = bao_tree::ChunkRanges::empty();
            let fetching = TransferError::StillFetching { held };
            crew.lacks(slow.source.peer, 0, false, BTreeSet::from([1]), fetching);
        }
        crew.leave(slow[0].source.peer, TransferError::Incomplete);
        crew.join(without.source.clone());
        let not_found = TransferError::Refused(BlocksRefusal::NotFound);
        crew.lacks(without.source.peer, 0, false, BTreeSet::new(), not_found);
        crew.leave(without.source.peer, TransferError::Incomplete);
        assert!(crew.may_gain());

        crew.leave(holder.source.peer, TransferError::Incomplete);
        assert!(!crew.may_gain());
        holder.conn.close(0u32.into(), b"gone");
        holder.source.conn.closed().await;
        assert!(crew.may_gain());
    }
}
