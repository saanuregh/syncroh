// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serving block and outboard requests, and the outboards blocks are encoded from.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex, Weak};

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{ReadAt, encode_ranges_validated};
use bao_tree::io::{EncodeError, round_up_to_chunks_groups};
use bao_tree::{ChunkNum, ChunkRanges};
use iroh::endpoint::{RecvStream, SendStream, VarInt};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::paths::NfcPath;
use tracing::debug;

use super::read_rule::{Request, choose_from, may_serve};
use super::{ContentKey, PIECE_CHUNKS, block_size, ranges_from_wire, ranges_to_wire};
use crate::protocol::{
    BlocksRefusal, FrameError, MAX_OUTBOARD_FILE, Message, Version, read_frame, write_frame,
};
use crate::scan::{FileVersion, Rebuilt, load_or_rebuild_outboard};
use crate::storage::{FolderHandle, StorageError};
use crate::transport::{ContentPlace, Shared, blocking};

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
    Stream(FrameError),
}

/// Answers one block stream, or from `syncroh/3` on one outboard stream; a request that names
/// its path only on `syncroh/4`. Any failure ends only this stream.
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
            let request = Request {
                folder: &folder,
                path: None,
                content,
            };
            stream_blocks(&shared, peer, request, &ranges, &mut send).await
        }
        Ok(Some(Message::GetPathBlocks {
            folder,
            path,
            content,
            ranges,
        })) if version.names_paths() => {
            let request = Request {
                folder: &folder,
                path: Some(&path),
                content,
            };
            stream_blocks(&shared, peer, request, &ranges, &mut send).await
        }
        Ok(Some(Message::GetOutboard { folder, content })) if version.has_outboards() => {
            let request = Request {
                folder: &folder,
                path: None,
                content,
            };
            return send_outboard(&shared, peer, request, send).await;
        }
        Ok(Some(Message::GetPathOutboard {
            folder,
            path,
            content,
        })) if version.names_paths() => {
            let request = Request {
                folder: &folder,
                path: Some(&path),
                content,
            };
            return send_outboard(&shared, peer, request, send).await;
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

/// Answers an outboard request with the outboard or its refusal, then finishes the stream.
async fn send_outboard(
    shared: &Shared,
    peer: Fingerprint,
    request: Request<'_>,
    mut send: SendStream,
) {
    let answer = match outboard_answer(shared, peer, request).await {
        Ok(answer) => answer,
        Err(reason) => {
            debug!(%peer, %reason, "refused an outboard request");
            Message::OutboardRefused { reason }
        }
    };
    if write_frame(&mut send, &answer).await.is_ok() {
        let _ = send.finish();
    }
}

/// Streams the blocks of the content `request` names.
async fn stream_blocks(
    shared: &Shared,
    peer: Fingerprint,
    request: Request<'_>,
    ranges: &[(u64, u64)],
    send: &mut SendStream,
) -> Result<(), ServeError> {
    use ServeError::Refuse;
    if !may_serve(&*shared.trust(), &peer, request) {
        return Err(Refuse(BlocksRefusal::Denied));
    }
    let requested = ranges_from_wire(ranges).ok_or(Refuse(BlocksRefusal::BadRequest))?;
    let (folder, place, outboard) = served_outboard(shared, peer, request)
        .await
        .map_err(Refuse)?;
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
        if !may_serve(&*shared.trust(), &peer, request) {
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

/// Where the folder holds the content `request` names for `peer` under the serving rule
/// ([`choose_from`]). A device fetching the content itself answers
/// [`BlocksRefusal::Fetching`].
fn choose_place(
    shared: &Shared,
    peer: Fingerprint,
    request: Request,
) -> Result<(FolderHandle, ContentPlace), BlocksRefusal> {
    let record = request
        .path
        .and_then(|path| shared.record_at(request.folder, path));
    let (folder, located) = match shared.locate(request.folder, &request.content) {
        Some((folder, located)) => (Some(folder), Some(located)),
        None => (None, None),
    };
    let place = choose_from(&*shared.trust(), &peer, request, record, located)?;
    Ok((folder.ok_or(BlocksRefusal::NotFound)?, place))
}

/// The place [`choose_place`] picks for the request, and the content's outboard.
async fn served_outboard(
    shared: &Shared,
    peer: Fingerprint,
    request: Request<'_>,
) -> Result<(FolderHandle, ContentPlace, Arc<PostOrderMemOutboard>), BlocksRefusal> {
    let (folder, place) = choose_place(shared, peer, request)?;
    let outboard = shared
        .outboards
        .get(request.folder, &folder, &place, request.content)
        .await
        .map_err(|error| {
            debug!(%error, path = ?request.path, "loading an outboard to serve");
            BlocksRefusal::Unavailable
        })?
        .ok_or(BlocksRefusal::NotFound)?;
    Ok((folder, place, outboard))
}

/// The [`Message::Outboard`] for the content, checked as a block request is. A file too large
/// for one frame ([`MAX_OUTBOARD_FILE`]) is refused as a bad request: the requester should
/// not have asked.
async fn outboard_answer(
    shared: &Shared,
    peer: Fingerprint,
    request: Request<'_>,
) -> Result<Message, BlocksRefusal> {
    if !may_serve(&*shared.trust(), &peer, request) {
        return Err(BlocksRefusal::Denied);
    }
    let (_, _, outboard) = served_outboard(shared, peer, request).await?;
    // Building a missing outboard can take long enough for access to be revoked meanwhile.
    if !may_serve(&*shared.trust(), &peer, request) {
        return Err(BlocksRefusal::Denied);
    }
    let size = outboard.tree.size();
    if size > MAX_OUTBOARD_FILE {
        return Err(BlocksRefusal::BadRequest);
    }
    Ok(Message::Outboard {
        size,
        bytes: outboard.data.clone(),
    })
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
