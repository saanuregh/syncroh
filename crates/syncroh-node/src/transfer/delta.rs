// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-place delta (M4 decision 4): before a fetch asks a peer on `syncroh/3` or later for
//! blocks, it keeps the 64 KiB groups that the file now at the request's path (an older
//! version) already holds.
//!
//! The fetcher asks the peer for the content's outboard ([`Message::GetOutboard`], on
//! `syncroh/4` [`Message::GetPathOutboard`]) and keeps it
//! only when every hash pair in it chains up to the content's root (`valid_outboard_ranges`).
//! It then hashes the old file group by group against that outboard (`valid_ranges`) and
//! writes each group that matches into the part file, recording it as verified, so the block
//! requests that follow ask only for the rest. A group is written from the same buffer that was
//! hashed, so a file that changes meanwhile only makes groups fail, and those are fetched; and
//! `finish_temp` hashes the whole result, as for every fetch. A peer that refuses, an outboard
//! that does not verify or a failure while reading leaves the rest of the fetch to the network.
//! The fetched outboard is not stored: the scan that follows the replace writes one.

use std::cell::RefCell;
use std::io;

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{ReadAt, valid_outboard_ranges, valid_ranges};
use bao_tree::{BaoTree, ChunkNum, ChunkRanges, blake3};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::BlockRequest;
use tracing::debug;

use super::crew::Source;
use super::{TransferError, open_request, read_answer};
use crate::protocol::{MAX_OUTBOARD_FILE, Message};
use crate::storage::{FolderHandle, TempFile};
use crate::text::error_chain;
use crate::transport::blocking;

/// How much of the old file is read at a time.
const READ_WINDOW: u64 = 1 << 20;

/// Writes into `temp` the groups of `missing` that the file at `request.path` holds, and
/// returns them; `None` when the peer refused or the request failed on the way, so a later
/// attempt may try again. A peer that answers with a wrong or unverifiable outboard settles
/// the delta as empty. The temp file moves through blocking work and comes back either way.
pub(super) async fn reuse_previous(
    source: &Source,
    folder_id: &str,
    folder: &FolderHandle,
    request: &BlockRequest,
    tree: BaoTree,
    missing: ChunkRanges,
    temp: TempFile,
) -> (TempFile, Option<ChunkRanges>) {
    // One group (or none) has no outboard and nothing worth a round trip.
    if tree.outboard_size() == 0 || request.size > MAX_OUTBOARD_FILE || missing.is_empty() {
        return (temp, None);
    }
    let (looker, path) = (folder.clone(), request.path.clone());
    let previous = blocking(move || looker.file_disk_entry(&path)).await;
    match previous {
        Ok(Some((_, meta))) if meta.size > 0 => {}
        Ok(_) => return (temp, None),
        Err(error) => {
            debug!(error = %error_chain(&error), "looking for the previous version failed");
            return (temp, None);
        }
    }
    let bytes = match request_outboard(source, folder_id, request, tree).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return (temp, None),
        Err(error) => {
            debug!(error = %error_chain(&error), "asking for an outboard failed");
            let wrong_answer = matches!(error, TransferError::Unexpected(_));
            return (temp, wrong_answer.then(ChunkRanges::empty));
        }
    };
    let (folder, path, content) = (folder.clone(), request.path.clone(), request.content);
    blocking(move || {
        let mut temp = temp;
        let outboard = PostOrderMemOutboard {
            root: blake3::Hash::from_bytes(content),
            tree,
            data: bytes,
        };
        if !outboard_verifies(&outboard) {
            debug!(%path, "the peer's outboard does not verify against the content's root");
            return (temp, Some(ChunkRanges::empty()));
        }
        let reused = copy_matching(&folder, &path, &outboard, &missing, &mut temp);
        (temp, Some(reused))
    })
    .await
}

/// The outboard the peer sends for the request; `None` when it refuses. The request takes one
/// of the connection's block stream permits, as a piece request does.
async fn request_outboard(
    source: &Source,
    folder_id: &str,
    request: &BlockRequest,
    tree: BaoTree,
) -> Result<Option<Vec<u8>>, TransferError> {
    let (folder, content) = (folder_id.to_owned(), request.content);
    let get = if source.version.names_paths() {
        Message::GetPathOutboard {
            folder,
            path: request.path.clone(),
            content,
        }
    } else {
        Message::GetOutboard { folder, content }
    };
    let Ok(_permit) = source.streams.acquire().await else {
        return Err(TransferError::Unexpected("block stream permits closed"));
    };
    let (_send, mut recv) = open_request(&source.conn, &get).await?;
    match read_answer(&mut recv).await? {
        Some(Message::Outboard { size, bytes })
            if size == request.size && bytes.len() as u64 == tree.outboard_size() =>
        {
            Ok(Some(bytes))
        }
        Some(Message::Outboard { .. }) => {
            Err(TransferError::Unexpected("an outboard for another size"))
        }
        Some(Message::OutboardRefused { reason }) => {
            debug!(%reason, "the peer refused an outboard");
            Ok(None)
        }
        Some(_) => Err(TransferError::Unexpected("expected an outboard")),
        None => Err(TransferError::Incomplete),
    }
}

/// Whether every hash pair of `outboard` chains up to its root.
fn outboard_verifies(outboard: &PostOrderMemOutboard) -> bool {
    let all = ChunkRanges::from(ChunkNum(0)..outboard.tree.chunks());
    let mut valid = ChunkRanges::empty();
    for range in valid_outboard_ranges(outboard, &all) {
        match range {
            Ok(range) => valid |= ChunkRanges::from(range),
            Err(_) => return false,
        }
    }
    valid == all
}

/// Hashes the groups of `missing` in the file at `path` against `outboard` and writes each one
/// that matches into `temp`; returns those written. Stops at the first read or write failure,
/// keeping what was written before.
fn copy_matching(
    folder: &FolderHandle,
    path: &NfcPath,
    outboard: &PostOrderMemOutboard,
    missing: &ChunkRanges,
    temp: &mut TempFile,
) -> ChunkRanges {
    let size = outboard.tree.size();
    let previous = PreviousFile {
        folder,
        path,
        window: RefCell::new(None),
    };
    let mut reused = ChunkRanges::empty();
    for range in valid_ranges(outboard, &previous, missing) {
        let range = match range {
            Ok(range) => range,
            Err(error) => {
                debug!(%path, error = %error_chain(&error), "reading the previous version failed");
                break;
            }
        };
        let (start, end) = (range.start.to_bytes(), range.end.to_bytes().min(size));
        // The bytes just hashed, still in the window they were read from.
        let Some(group) = previous.held(start, end) else {
            continue;
        };
        if let Err(error) = temp.write_at(start, &group) {
            debug!(error = %error_chain(&error), "writing a group of the previous version failed");
            break;
        }
        reused |= ChunkRanges::from(range);
    }
    reused
}

/// The old file, read through storage a window at a time; the window also holds the bytes
/// of the group `valid_ranges` hashed last, so exactly those are written.
struct PreviousFile<'a> {
    folder: &'a FolderHandle,
    path: &'a NfcPath,
    /// The window's start offset and bytes, once one was read.
    window: RefCell<Option<(u64, Vec<u8>)>>,
}

impl PreviousFile<'_> {
    /// Bytes `start..end`, when the current window holds all of them.
    fn held(&self, start: u64, end: u64) -> Option<Vec<u8>> {
        let window = self.window.borrow();
        let (offset, data) = window.as_ref()?;
        let from = usize::try_from(start.checked_sub(*offset)?).ok()?;
        let to = usize::try_from(end.checked_sub(*offset)?).ok()?;
        data.get(from..to).map(<[u8]>::to_vec)
    }
}

impl ReadAt for PreviousFile<'_> {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut window = self.window.borrow_mut();
        // A position inside the loaded window's span but past its bytes reads as the end of
        // the file: reading again could join bytes of two versions into one hashed group.
        let start = pos - pos % READ_WINDOW;
        if window.as_ref().is_none_or(|(offset, _)| *offset != start) {
            let data = self
                .folder
                .read_range(self.path, start, READ_WINDOW)
                .map_err(io::Error::other)?;
            *window = Some((start, data));
        }
        let Some((offset, data)) = window.as_ref() else {
            return Ok(0);
        };
        let from = usize::try_from(pos - *offset).unwrap_or(usize::MAX);
        let available = data.get(from..).unwrap_or_default();
        let len = buf.len().min(available.len());
        buf[..len].copy_from_slice(&available[..len]);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use bao_tree::io::outboard::PostOrderMemOutboard;

    use super::*;
    use crate::transfer::block_size;

    fn bytes(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// An outboard is kept only when its pairs chain up to the root asked for: one built for
    /// other bytes of the same size, or with one pair changed, is refused.
    #[test]
    fn only_an_outboard_of_the_root_verifies() {
        let data = bytes(1, 300 * 1024);
        let good = PostOrderMemOutboard::create(&data, block_size());
        assert!(outboard_verifies(&good));

        let other = PostOrderMemOutboard::create(bytes(2, data.len()), block_size());
        let wrong_root = PostOrderMemOutboard {
            root: good.root,
            tree: other.tree,
            data: other.data,
        };
        assert!(!outboard_verifies(&wrong_root));

        let mut flipped = good.clone();
        flipped.data[5] ^= 1;
        assert!(!outboard_verifies(&flipped));
    }
}
