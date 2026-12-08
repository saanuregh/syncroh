// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The peers one fetch attempt takes pieces from (`pieces.rs`), and what became of those that
//! left it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use iroh::endpoint::Connection;
use syncroh_core::crypto::Fingerprint;
use tokio::sync::{Semaphore, mpsc};
use tracing::debug;

use super::TransferError;
use super::pieces::MAX_PEERS_PER_FETCH;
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
    pub(super) active: BTreeMap<Fingerprint, Source>,
    /// Left after an answer about the content (refused, or data that does not verify): not
    /// asked again in this attempt.
    refused: BTreeSet<Fingerprint>,
    /// Left when this session failed; a later session with the peer may join.
    lost: BTreeMap<Fingerprint, u64>,
    pub(super) not_found: Vec<Fingerprint>,
    /// The peer that left last, and its error until [`Crew::last_error`] takes it.
    pub(super) last_peer: Option<Fingerprint>,
    last_error: Option<TransferError>,
    pub(super) joining: mpsc::UnboundedReceiver<Source>,
    /// False once `joining` closed.
    pub(super) open: bool,
}

impl Crew {
    pub(super) fn new(joining: mpsc::UnboundedReceiver<Source>) -> Crew {
        let mut crew = Crew {
            active: BTreeMap::new(),
            refused: BTreeSet::new(),
            lost: BTreeMap::new(),
            not_found: Vec::new(),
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
        if !self.active.contains_key(&peer) && self.active.len() >= MAX_PEERS_PER_FETCH {
            return;
        }
        self.lost.remove(&peer);
        self.active.insert(peer, source);
    }

    /// A `syncroh/3` peer, to ask for the content's outboard.
    pub(super) fn outboard_source(&self) -> Option<&Source> {
        self.active
            .values()
            .find(|source| source.version.has_outboards())
    }

    pub(super) fn leave(&mut self, peer: Fingerprint, error: TransferError) {
        let Some(source) = self.active.remove(&peer) else {
            return;
        };
        debug!(%peer, error = %crate::text::error_chain(&error), "a peer left the fetch");
        match &error {
            TransferError::Refused(refusal) => {
                if matches!(refusal, BlocksRefusal::NotFound) {
                    self.not_found.push(peer);
                }
                self.refused.insert(peer);
            }
            TransferError::Corrupt(_)
            | TransferError::Unrequested
            | TransferError::Unexpected(_) => {
                self.refused.insert(peer);
            }
            _ => {
                self.lost.insert(peer, source.link);
            }
        }
        self.last_peer = Some(peer);
        self.last_error = Some(error);
    }

    /// The error that ended the attempt once every peer left.
    pub(super) fn last_error(&mut self) -> TransferError {
        self.last_error.take().unwrap_or(TransferError::Incomplete)
    }
}
