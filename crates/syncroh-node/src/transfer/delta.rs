// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-place delta (M4 decision 4): before a fetch asks a peer for blocks, it keeps
//! the 64 KiB groups that the file now at the request's path (an older version) already holds.
//!
//! The fetcher asks its peers for the content's outboard ([`Message::GetOutboard`]) and keeps one
//! only when every hash pair in it chains up to the content's root (`valid_outboard_ranges`).
//! It then hashes the old file group by group against that outboard (`valid_ranges`) and
//! writes each group that matches into the part file, recording it as verified, so the block
//! requests that follow ask only for the rest. A group is written from the same buffer that was
//! hashed, so a file that changes meanwhile only makes groups fail, and those are fetched; and
//! `finish_temp` hashes the whole result, as for every fetch. A peer that refuses, an outboard
//! that does not verify or a failure while reading leaves the rest of the fetch to the network.
//! A peer that still fetches the content itself may have the outboard later, so the fetch can
//! wait for it (`fetch_with` in `transfer.rs`).
//! The fetched outboard is not stored, since the scan that follows the replace writes one, but
//! meanwhile other devices that fetch the content get it, and the reused pieces, from this one.

use std::cell::RefCell;
use std::io;
use std::time::Duration;

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{ReadAt, valid_outboard_ranges, valid_ranges};
use bao_tree::{BaoTree, ChunkNum, ChunkRanges, blake3};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::BlockRequest;
use tokio::task::JoinSet;
use tracing::debug;

use super::crew::Source;
use super::holding::Holding;
use super::pieces::{Job, MAX_PEERS_PER_FETCH};
use super::{TransferError, open_request, read_answer};
use crate::protocol::{BlocksRefusal, MAX_OUTBOARD_FILE, Message};
use crate::storage::{FolderHandle, TempFile};
use crate::text::error_chain;
use crate::transport::blocking;

/// How much of the old file is read at a time.
const READ_WINDOW: u64 = 1 << 20;
/// How long a peer may take to give an outboard before another one is asked too.
const OUTBOARD_PATIENCE: Duration = Duration::from_secs(5);

/// What asking the peers for the outboard came to.
pub(super) enum Delta {
    /// An outboard verified, and these groups came from the old file.
    Reused(ChunkRanges),
    /// No outboard verified, but a wrong one came. That settles the delta, so a peer cannot hold up
    /// every attempt with its wrong answer.
    Wrong,
    /// No peer gave the outboard, but this one still fetches the content itself and may have it
    /// later.
    StillFetching(Fingerprint),
    /// There is nothing to reuse, or every peer refused or failed on the way, so a later attempt
    /// may try again.
    Open,
}

/// Writes into `temp` the groups of `missing` that the file at `request.path` holds, by the
/// outboard one of `sources` gives. The temp file moves through blocking work and comes back
/// either way.
pub(super) async fn reuse_previous(
    sources: Vec<Source>,
    job: &Job,
    folder: &FolderHandle,
    request: &BlockRequest,
    missing: ChunkRanges,
    temp: TempFile,
) -> (TempFile, Delta) {
    let tree = job.tree;
    // One group (or none) has no outboard and nothing worth a round trip.
    if tree.outboard_size() == 0 || request.size > MAX_OUTBOARD_FILE || missing.is_empty() {
        return (temp, Delta::Open);
    }
    let (looker, path) = (folder.clone(), request.path.clone());
    let previous = blocking(move || looker.file_disk_entry(&path)).await;
    match previous {
        Ok(Some((_, meta))) if meta.size > 0 => {}
        Ok(_) => return (temp, Delta::Open),
        Err(error) => {
            debug!(error = %error_chain(&error), "looking for the previous version failed");
            return (temp, Delta::Open);
        }
    }
    let outboard = match first_outboard(sources, &job.folder_id, request, tree).await {
        Ok(outboard) => outboard,
        Err(delta) => return (temp, delta),
    };
    let (folder, path) = (folder.clone(), request.path.clone());
    let holding = job.holding.clone();
    blocking(move || {
        let mut temp = temp;
        // Before the old file is read, which can take long: peers may wait for the outboard.
        if let Some(holding) = holding {
            holding.set_pairs(outboard.data.clone());
        }
        let reused = copy_matching(&folder, &path, &outboard, &missing, &mut temp);
        (temp, Delta::Reused(reused))
    })
    .await
}

/// Gives `holding` the outboard again, for the devices that wait for it here. This fetch does not
/// need it, so it gives up once a second peer had its turn; a large outboard may take longer than
/// that over a slow link, and those devices then wait for the file.
pub(super) async fn fetch_outboard_again(
    sources: Vec<Source>,
    job: &Job,
    request: &BlockRequest,
    holding: &Holding,
) {
    let first = first_outboard(sources, &job.folder_id, request, job.tree);
    if let Ok(Ok(outboard)) = tokio::time::timeout(2 * OUTBOARD_PATIENCE, first).await {
        holding.set_pairs(outboard.data);
    }
}

/// Asks `sources` for the outboard and returns the first that verifies. The next one is asked
/// when one fails, and also when none answered for [`OUTBOARD_PATIENCE`], so that a silent peer
/// does not hold up the fetch; not all at once, since an outboard takes up to 16 MiB, and its
/// holder may have to hash the whole file for it.
async fn first_outboard(
    sources: Vec<Source>,
    folder_id: &str,
    request: &BlockRequest,
    tree: BaoTree,
) -> Result<PostOrderMemOutboard, Delta> {
    let mut sources = sources.into_iter();
    let mut asked = JoinSet::new();
    let mut outcome = Delta::Open;
    loop {
        if asked.len() < MAX_PEERS_PER_FETCH
            && let Some(source) = sources.next()
        {
            let (folder_id, request) = (folder_id.to_owned(), request.clone());
            asked.spawn(async move {
                let answer = request_outboard(&source, folder_id, &request, tree).await;
                (source.peer, answer)
            });
        }
        let joined = tokio::select! {
            joined = asked.join_next() => joined,
            () = tokio::time::sleep(OUTBOARD_PATIENCE) => continue,
        };
        let (peer, answer) = match joined {
            Some(Ok(answered)) => answered,
            Some(Err(error)) if error.is_cancelled() => continue,
            Some(Err(error)) => std::panic::resume_unwind(error.into_panic()),
            None => return Err(outcome),
        };
        let error = match answer {
            Ok(outboard) => return Ok(outboard),
            Err(error) => error,
        };
        debug!(%peer, error = %error_chain(&error), "asking for an outboard failed");
        outcome = match (error, outcome) {
            (TransferError::Refused(BlocksRefusal::Fetching), _) => Delta::StillFetching(peer),
            (TransferError::Unexpected(_), Delta::Open) => Delta::Wrong,
            (_, outcome) => outcome,
        };
    }
}

/// The outboard the peer sends for the request, verified. The request takes one of the
/// connection's block stream permits, as a piece request does.
async fn request_outboard(
    source: &Source,
    folder: String,
    request: &BlockRequest,
    tree: BaoTree,
) -> Result<PostOrderMemOutboard, TransferError> {
    let content = request.content;
    let Ok(_permit) = source.streams.acquire().await else {
        return Err(TransferError::Unexpected("block stream permits closed"));
    };
    let get = Message::GetOutboard { folder, content };
    let (_send, mut recv) = open_request(&source.conn, &get).await?;
    let data = match read_answer(&mut recv).await? {
        Some(Message::Outboard { size, bytes })
            if size == request.size && bytes.len() as u64 == tree.outboard_size() =>
        {
            bytes
        }
        Some(Message::Outboard { .. }) => {
            return Err(TransferError::Unexpected("an outboard for another size"));
        }
        Some(Message::OutboardRefused { reason }) => return Err(TransferError::Refused(reason)),
        Some(_) => return Err(TransferError::Unexpected("expected an outboard")),
        None => return Err(TransferError::Incomplete),
    };
    let outboard = PostOrderMemOutboard {
        root: blake3::Hash::from_bytes(content),
        tree,
        data,
    };
    blocking(move || outboard_verifies(&outboard).then_some(outboard))
        .await
        .ok_or(TransferError::Unexpected(
            "an outboard that does not verify against the content's root",
        ))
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
    use std::path::Path;

    use super::*;
    use crate::protocol::{read_frame, write_frame};
    use crate::storage::{FolderSettings, MemFs, Storage};
    use crate::transfer::block_size;
    use crate::transfer::test_peer::{TestPeer, peer};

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
    /// Peers 1, 2 and so on, which give these answers to a request for an outboard; `None` stands
    /// for no answer.
    async fn answering(answers: Vec<Option<Message>>) -> (Vec<TestPeer>, JoinSet<()>) {
        let (mut peers, mut serving) = (Vec::new(), JoinSet::new());
        for (n, answer) in (1..).zip(answers) {
            let peer = TestPeer::connect(n).await;
            let conn = peer.conn.clone();
            serving.spawn(async move {
                // A peer after a good answer is never asked.
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                let get = read_frame(&mut recv).await.unwrap();
                assert!(matches!(get, Some(Message::GetOutboard { .. })));
                if let Some(answer) = answer {
                    write_frame(&mut send, &answer).await.unwrap();
                    send.finish().unwrap();
                }
                conn.closed().await;
            });
            peers.push(peer);
        }
        (peers, serving)
    }

    fn sources(peers: &[TestPeer]) -> Vec<Source> {
        peers.iter().map(|peer| peer.source.clone()).collect()
    }

    async fn asked(
        request: &BlockRequest,
        answers: Vec<Option<Message>>,
    ) -> Result<PostOrderMemOutboard, Delta> {
        let (peers, _serving) = answering(answers).await;
        let tree = BaoTree::new(request.size, block_size());
        let first = first_outboard(sources(&peers), "photos", request, tree);
        tokio::time::timeout(4 * OUTBOARD_PATIENCE, first)
            .await
            .expect("an answer though one peer is silent")
    }

    /// A 300 KiB file: the request for it and its outboard.
    fn wanted() -> (BlockRequest, PostOrderMemOutboard) {
        let data = bytes(1, 300 * 1024);
        let outboard = PostOrderMemOutboard::create(&data, block_size());
        let request = BlockRequest {
            path: NfcPath::parse("video.mp4").unwrap(),
            content: *outboard.root.as_bytes(),
            size: data.len() as u64,
        };
        (request, outboard)
    }

    /// A holding that lost its outboard gets it from the second peer when the first is silent.
    #[tokio::test]
    async fn a_silent_peer_does_not_keep_the_outboard_from_a_holding() {
        let (request, good) = wanted();
        let fs = MemFs::new();
        let root = Path::new("/folder");
        fs.user_create_dir(root, ".syncroh").unwrap();
        let folder = fs.open_folder(root, FolderSettings::default()).unwrap();
        let holding = Holding::new(&folder, request.content, good.tree, ChunkRanges::empty());
        let job = Job {
            folder_id: "photos".to_owned(),
            content: request.content,
            tree: good.tree,
            holding: None,
        };
        let answer = Message::Outboard {
            size: request.size,
            bytes: good.data.clone(),
        };
        let (peers, _serving) = answering(vec![None, Some(answer)]).await;
        fetch_outboard_again(sources(&peers), &job, &request, &holding).await;
        assert_eq!(holding.outboard(), Some(good.data));
    }

    /// One good answer is enough, whatever other peers say or fail to say. Without one, a peer
    /// still fetching the content may have the outboard later; otherwise a wrong answer settles
    /// it, and a refusal leaves it open.
    #[tokio::test]
    async fn the_first_good_outboard_is_taken() {
        let (request, good) = wanted();
        let outboard = |bytes: Vec<u8>| Message::Outboard {
            size: request.size,
            bytes,
        };
        let right = || Some(outboard(good.data.clone()));
        let wrong = || Some(outboard(vec![7; good.data.len()]));
        let refused = |reason| Some(Message::OutboardRefused { reason });
        let fetching = || refused(BlocksRefusal::Fetching);
        let first = asked(&request, vec![None, wrong(), fetching(), right()]).await;
        assert!(first.is_ok_and(|outboard| outboard.data == good.data));
        let Err(Delta::StillFetching(from)) = asked(&request, vec![wrong(), fetching()]).await
        else {
            panic!("the peer still fetching may have it later");
        };
        assert_eq!(from, peer(2));
        let settled = asked(&request, vec![wrong()]).await;
        assert!(matches!(settled, Err(Delta::Wrong)));
        let unavailable = refused(BlocksRefusal::Unavailable);
        let failed = asked(&request, vec![unavailable]).await;
        assert!(matches!(failed, Err(Delta::Open)));
    }
}
