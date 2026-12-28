// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a fetch holds before its file is in place, so other devices can take it meanwhile.
//!
//! A [`Holding`] knows the ranges a fetch verified, the file they are in and the hash pairs
//! that came with them, which is all bao-tree needs to encode those ranges again. It serves
//! from the fetch's first verified piece until a step put the file in place, when it is served
//! like any other (`serve.rs`). Encoding checks every group against the content's root, so a
//! part file damaged on disk is refused, never passed on.

use std::io;
use std::sync::{Mutex, MutexGuard};

use bao_tree::io::EncodeError;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{Outboard, OutboardMut, ReadAt, encode_ranges_validated};
use bao_tree::{BaoTree, ChunkNum, ChunkRanges, TreeNode, blake3};

use super::CHUNK_BYTES;
use super::queue::whole_pieces;
use crate::protocol::MAX_OUTBOARD_FILE;
use crate::storage::{FileRead, FolderHandle};

/// Whether a file of `chunks` chunks is shared while it is fetched: one over
/// [`MAX_OUTBOARD_FILE`], which bounds an outboard on the wire too, is not, since its hash
/// pairs would take too much memory.
pub(super) fn shares_unfinished(chunks: ChunkNum) -> bool {
    chunks.0 <= MAX_OUTBOARD_FILE / CHUNK_BYTES
}

/// The hashes of a tree node's two children.
pub(super) type HashPair = (blake3::Hash, blake3::Hash);

pub(crate) struct Holding {
    content: [u8; 32],
    pub(super) tree: BaoTree,
    state: Mutex<State>,
    /// The hash pairs that verified so far, zeros elsewhere; without data until the first.
    pairs: Mutex<PostOrderMemOutboard>,
}

struct State {
    folder: FolderHandle,
    /// The part file of the last attempt.
    temp: String,
    /// What can be served.
    verified: ChunkRanges,
    /// Ranges verified before this holding was there, so without hash pairs to serve them.
    unpaired: ChunkRanges,
    /// Every hash pair is known, from an outboard that verified.
    all_pairs: bool,
    /// Set once nobody is served from here any more, though an attempt may still run.
    released: bool,
}

impl Holding {
    /// The holding of a fetch that verified `unpaired` earlier.
    pub(super) fn new(
        folder: &FolderHandle,
        content: [u8; 32],
        tree: BaoTree,
        unpaired: ChunkRanges,
    ) -> Holding {
        Holding {
            content,
            tree,
            state: Mutex::new(State {
                folder: folder.clone(),
                temp: String::new(),
                verified: ChunkRanges::empty(),
                unpaired,
                all_pairs: false,
                released: false,
            }),
            pairs: Mutex::new(PostOrderMemOutboard {
                root: blake3::Hash::from_bytes(content),
                tree,
                data: Vec::new(),
            }),
        }
    }

    /// An attempt starts that writes to the part file `temp`, which holds `verified`.
    pub(super) fn start(&self, folder: &FolderHandle, temp: &str, verified: &ChunkRanges) {
        let mut state = self.state();
        state.folder = folder.clone();
        state.temp = temp.to_owned();
        // What is not verified any more comes again, with its pairs.
        state.unpaired = &state.unpaired & verified;
        state.verified = verified - &state.unpaired;
    }

    /// `piece` is verified in the part file, and the hash pairs that came with it were saved.
    /// Returns whether it is served from now on.
    pub(super) fn add(&self, piece: &ChunkRanges) -> bool {
        let mut state = self.state();
        let served = !state.released && (piece & &state.unpaired).is_empty();
        if served {
            state.verified |= piece.clone();
        }
        served
    }

    /// The file is gone: nothing of it is held any more.
    pub(super) fn clear(&self) {
        self.state().verified = ChunkRanges::empty();
    }

    /// Nothing is served from here any more, whatever an attempt still running adds.
    pub(super) fn release(&self) {
        self.state().released = true;
    }

    /// Keeps hash pairs that verified.
    pub(super) fn save_pairs(&self, verified: &[(TreeNode, HashPair)]) {
        if verified.is_empty() {
            return;
        }
        let mut pairs = self.pairs();
        if pairs.data.is_empty() {
            let len = usize::try_from(self.tree.outboard_size()).unwrap_or(usize::MAX);
            pairs.data = vec![0; len];
        }
        for (node, pair) in verified {
            // Saving into memory cannot fail.
            let _ = pairs.save(*node, pair);
        }
    }

    /// Keeps every hash pair at once, from an outboard that verified against the root.
    pub(super) fn set_pairs(&self, outboard: Vec<u8>) {
        if outboard.len() as u64 == self.tree.outboard_size() {
            self.pairs().data = outboard;
            let mut state = self.state();
            state.unpaired = ChunkRanges::empty();
            state.all_pairs = true;
        }
    }

    /// Whether an attempt has got the content's outboard ([`Holding::set_pairs`]).
    pub(super) fn has_outboard(&self) -> bool {
        self.state().all_pairs
    }

    /// The content's outboard, once an attempt has got it.
    pub(super) fn outboard(&self) -> Option<Vec<u8>> {
        let known = {
            let state = self.state();
            state.all_pairs && !state.released
        };
        known.then(|| self.pairs().data.clone())
    }

    /// Whether all of `wanted` can be served; if not, the whole pieces that can, as of the
    /// same moment, so they never include a piece just refused.
    pub(super) fn cover(&self, wanted: &ChunkRanges) -> Result<(), ChunkRanges> {
        let state = self.state();
        if state.released {
            return Err(ChunkRanges::empty());
        }
        if state.verified.is_superset(wanted) {
            return Ok(());
        }
        Err(whole_pieces(&state.verified, self.tree.chunks()))
    }

    /// The whole pieces held.
    pub(super) fn held(&self) -> ChunkRanges {
        let state = self.state();
        if state.released {
            return ChunkRanges::empty();
        }
        whole_pieces(&state.verified, self.tree.chunks())
    }

    /// Blocking. Bao-encodes `ranges`, which must be held.
    pub(super) fn encode(&self, ranges: &ChunkRanges) -> Result<Vec<u8>, EncodeError> {
        let (folder, temp) = {
            let state = self.state();
            (state.folder.clone(), state.temp.clone())
        };
        let file = folder
            .open_fetched(&temp, &self.content)
            .map_err(io::Error::other)?;
        let mut encoded = Vec::new();
        encode_ranges_validated(FetchedFile(file), self, ranges, &mut encoded)?;
        Ok(encoded)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("holding lock poisoned")
    }

    fn pairs(&self) -> MutexGuard<'_, PostOrderMemOutboard> {
        self.pairs.lock().expect("hash pair lock poisoned")
    }
}

impl Outboard for Holding {
    fn root(&self) -> blake3::Hash {
        blake3::Hash::from_bytes(self.content)
    }

    fn tree(&self) -> BaoTree {
        self.tree
    }

    fn load(&self, node: TreeNode) -> io::Result<Option<HashPair>> {
        let pairs = self.pairs();
        if pairs.data.is_empty() {
            // Zeros stand for a pair not known yet; they never verify.
            let unknown = blake3::Hash::from_bytes([0; 32]);
            return Ok(Some((unknown, unknown)));
        }
        pairs.load(node)
    }
}

struct FetchedFile(Box<dyn FileRead>);

impl ReadAt for FetchedFile {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(buf, pos)
    }
}
