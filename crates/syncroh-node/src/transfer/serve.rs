// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serving block and outboard requests, and the outboards blocks are encoded from. For content
//! this device is still fetching, both come from what the fetch holds (`holding.rs`).

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex, Weak};

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{ReadAt, encode_ranges_validated};
use bao_tree::io::{EncodeError, round_up_to_chunks_groups};
use bao_tree::{BaoTree, ChunkNum, ChunkRanges};
use iroh::endpoint::{RecvStream, SendStream, VarInt};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::paths::NfcPath;
use tracing::debug;

use super::holding::Holding;
use super::{
    ContentKey, PIECE_CHUNKS, block_size, held_messages, ranges_from_wire, ranges_to_wire,
};
use crate::protocol::{
    BlocksRefusal, FrameError, MAX_OUTBOARD_FILE, Message, Version, read_frame, write_frame,
};
use crate::scan::{FileVersion, Rebuilt, load_or_rebuild_outboard};
use crate::storage::{FolderHandle, StorageError};
use crate::transport::{ContentPlace, Located, Shared, blocking};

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

enum ServeError {
    Refuse(BlocksRefusal),
    /// This device fetches the content itself and holds only these pieces of it.
    StillFetching(ChunkRanges),
    Stream(FrameError),
}

impl From<BlocksRefusal> for ServeError {
    fn from(refusal: BlocksRefusal) -> ServeError {
        ServeError::Refuse(refusal)
    }
}

/// Answers one block stream, or from `syncroh/3` on one outboard stream; any failure ends only
/// this stream.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    peer: Fingerprint,
    version: Version,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let outcome = match read_frame(&mut recv).await {
        Ok(Some(Message::GetBlocks {
            folder,
            content,
            ranges,
        })) => {
            let _serving = shared.serving();
            match stream_blocks(&shared, peer, &folder, content, &ranges, &mut send).await {
                Err(ServeError::StillFetching(held)) => {
                    say_held(version, &folder, content, &held, &mut send)
                        .await
                        .and(Err(BlocksRefusal::Fetching.into()))
                }
                outcome => outcome,
            }
        }
        Ok(Some(Message::GetOutboard { folder, content })) if version.has_outboards() => {
            let answer = match outboard_answer(&shared, peer, &folder, content).await {
                Ok(answer) => answer,
                Err(reason) => {
                    debug!(%peer, %reason, "refused an outboard request");
                    Message::OutboardRefused { reason }
                }
            };
            if write_frame(&mut send, &answer).await.is_ok() {
                let _ = send.finish();
            }
            return;
        }
        Ok(_) => Err(ServeError::Refuse(BlocksRefusal::BadRequest)),
        Err(error) => Err(ServeError::Stream(error)),
    };
    let end = match outcome {
        Ok(()) => Message::BlocksEnd,
        Err(ServeError::Refuse(refusal)) => {
            debug!(%peer, %refusal, "refused a block request");
            Message::BlocksRefused(refusal)
        }
        Err(ServeError::StillFetching(_)) => Message::BlocksRefused(BlocksRefusal::Fetching),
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

/// Tells a peer whose session takes it which pieces of `content` it can have.
async fn say_held(
    version: Version,
    folder_id: &str,
    content: [u8; 32],
    held: &ChunkRanges,
    send: &mut SendStream,
) -> Result<(), ServeError> {
    if version.shares_unfinished() {
        for message in held_messages(folder_id, content, held) {
            write_frame(send, &message)
                .await
                .map_err(ServeError::Stream)?;
        }
    }
    Ok(())
}

async fn stream_blocks(
    shared: &Shared,
    peer: Fingerprint,
    folder_id: &str,
    content: [u8; 32],
    ranges: &[(u64, u64)],
    send: &mut SendStream,
) -> Result<(), ServeError> {
    if !shared.may_read(&peer, folder_id) {
        return Err(BlocksRefusal::Denied.into());
    }
    let requested = ranges_from_wire(ranges).ok_or(BlocksRefusal::BadRequest)?;
    let mut served = Served::find(shared, folder_id, content).await?;
    let chunks = served.tree().chunks();
    let wanted =
        round_up_to_chunks_groups(requested, block_size()) & ChunkRanges::from(ChunkNum(0)..chunks);
    if let Served::Unfinished(holding) = &served {
        holding.cover(&wanted).map_err(ServeError::StillFetching)?;
    }
    let mut start = 0;
    while start < chunks.0 {
        let end = start.saturating_add(PIECE_CHUNKS).min(chunks.0);
        let part = &wanted & &ChunkRanges::from(ChunkNum(start)..ChunkNum(end));
        start = end;
        if part.is_empty() {
            continue;
        }
        if !shared.may_read(&peer, folder_id) {
            return Err(BlocksRefusal::Denied.into());
        }
        let encoded = match served.encode(part.clone()).await {
            Err(ServeError::StillFetching(_)) => {
                // A step may just have put the file in place.
                served = Served::find(shared, folder_id, content).await?;
                served.encode(part.clone()).await?
            }
            encoded => encoded?,
        };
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

/// Where the folder holds `content`, and its outboard; [`BlocksRefusal::Fetching`] while this
/// device fetches the content itself.
async fn served_outboard(
    shared: &Shared,
    folder_id: &str,
    content: [u8; 32],
) -> Result<(FolderHandle, ContentPlace, Arc<PostOrderMemOutboard>), BlocksRefusal> {
    let (folder, place) = match shared.locate(folder_id, &content) {
        Some((folder, Located::At(place))) => (folder, place),
        Some((_, Located::Fetching)) => return Err(BlocksRefusal::Fetching),
        None => return Err(BlocksRefusal::NotFound),
    };
    let outboard = shared
        .outboards
        .get(folder_id, &folder, &place, content)
        .await
        .map_err(|error| {
            debug!(%error, "loading an outboard to serve");
            BlocksRefusal::Unavailable
        })?
        .ok_or(BlocksRefusal::NotFound)?;
    Ok((folder, place, outboard))
}

/// The [`Message::Outboard`] for `content`, checked as a block request is. A device fetching the
/// content itself has it once its own in-place delta got it (`delta.rs`). A file too large for
/// one frame ([`MAX_OUTBOARD_FILE`]) is refused as a bad request: the requester should not have
/// asked.
async fn outboard_answer(
    shared: &Shared,
    peer: Fingerprint,
    folder_id: &str,
    content: [u8; 32],
) -> Result<Message, BlocksRefusal> {
    if !shared.may_read(&peer, folder_id) {
        return Err(BlocksRefusal::Denied);
    }
    let served = Served::find(shared, folder_id, content).await?;
    // Building a missing outboard can take long enough for access to be revoked meanwhile.
    if !shared.may_read(&peer, folder_id) {
        return Err(BlocksRefusal::Denied);
    }
    let size = served.tree().size();
    if size > MAX_OUTBOARD_FILE {
        return Err(BlocksRefusal::BadRequest);
    }
    let bytes = match served {
        Served::File { outboard, .. } => outboard.data.clone(),
        Served::Unfinished(holding) => holding.outboard().ok_or(BlocksRefusal::Fetching)?,
    };
    Ok(Message::Outboard { size, bytes })
}

/// Where a request is served from.
enum Served {
    File {
        file: Arc<FolderFile>,
        outboard: Arc<PostOrderMemOutboard>,
    },
    /// Content this device is still fetching.
    Unfinished(Arc<Holding>),
}

impl Served {
    async fn find(
        shared: &Shared,
        folder_id: &str,
        content: [u8; 32],
    ) -> Result<Served, BlocksRefusal> {
        // Its holding is released once the file is in place, so where neither is found at
        // first, the file may be there on a second look.
        for _ in 0..2 {
            if !matches!(
                shared.locate(folder_id, &content),
                Some((_, Located::Fetching))
            ) {
                break;
            }
            if let Some(holding) = shared.transfers.holding(folder_id, content) {
                return Ok(Served::Unfinished(holding));
            }
        }
        let (folder, place, outboard) = served_outboard(shared, folder_id, content).await?;
        let file = Arc::new(FolderFile {
            folder,
            path: place.path,
        });
        Ok(Served::File { file, outboard })
    }

    fn tree(&self) -> BaoTree {
        match self {
            Served::File { outboard, .. } => outboard.tree,
            Served::Unfinished(holding) => holding.tree,
        }
    }

    async fn encode(&self, part: ChunkRanges) -> Result<Vec<u8>, ServeError> {
        match self {
            Served::File { file, outboard } => {
                let (file, outboard) = (file.clone(), outboard.clone());
                blocking(move || {
                    let mut encoded = Vec::new();
                    encode_ranges_validated(&*file, &*outboard, &part, &mut encoded)
                        .map(|()| encoded)
                })
                .await
                .map_err(|error| {
                    debug!(%error, "serving a file against its outboard");
                    serve_refusal(&error).into()
                })
            }
            Served::Unfinished(holding) => {
                let holding = holding.clone();
                blocking(move || holding.encode(&part))
                    .await
                    .map_err(|error| {
                        debug!(%error, "serving an unfinished fetch");
                        ServeError::StillFetching(ChunkRanges::empty())
                    })
            }
        }
    }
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
