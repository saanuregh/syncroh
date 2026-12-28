// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! BLAKE3 hashing with bao outboards (decision 2). The outboard is stored as
//! `.syncroh/outboard/<hex>`: the file size as 8 little-endian bytes, then the post-order hash
//! pairs for 64 KiB chunk groups, as `bao_tree::io::sync::outboard_post_order` writes them.

use std::io::{self, Read};

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::{BaoTree, BlockSize, blake3};
use syncroh_core::paths::NfcPath;

use crate::storage::{
    FileRead, FolderHandle, FsError, Meta, StorageError, display, hex, in_use, io_error,
};

/// log2 of the chunk group size in 1 KiB BLAKE3 chunks: 64 KiB groups.
pub const CHUNK_GROUP_LOG: u8 = 6;

const SIZE_PREFIX: usize = 8;

fn block_size() -> BlockSize {
    BlockSize::from_chunk_log(CHUNK_GROUP_LOG)
}

pub(crate) enum Outcome {
    /// The content and the metadata of the inode it came from.
    Hashed {
        content: [u8; 32],
        meta: Meta,
    },
    /// The file changed or disappeared while it was hashed, or another program keeps others
    /// from reading it.
    Changed,
    Failed(StorageError),
}

/// Reads the file through `read_at`, reporting progress.
struct Source<'a> {
    reader: &'a dyn FileRead,
    offset: u64,
    path: &'a NfcPath,
    progress: &'a dyn Fn(&NfcPath, u64),
}

impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.reader.read_at(buf, self.offset)?;
        self.offset += read as u64;
        (self.progress)(self.path, self.offset);
        Ok(read)
    }
}

/// Hashes the file at `raw`, stores its outboard (only if the content is `expected`, when
/// given), and checks with a fresh `lstat` that the inode at the path is still the one hashed,
/// unchanged.
pub(crate) fn hash_file(
    folder: &FolderHandle,
    raw: &[u8],
    path: &NfcPath,
    progress: &dyn Fn(&NfcPath, u64),
    expected: Option<&[u8; 32]>,
) -> Outcome {
    let reader = match folder.backend().open_read(raw) {
        Ok(reader) => reader,
        Err(FsError::NotFound) => return Outcome::Changed,
        Err(FsError::Io(error)) if in_use(&error) => return Outcome::Changed,
        Err(error) => return Outcome::Failed(error.into_storage("open", &display(raw))),
    };
    let before = match reader.meta() {
        Ok(meta) => meta,
        Err(source) => {
            return Outcome::Failed(io_error("stat", &display(raw), source));
        }
    };
    let tree = BaoTree::new(before.size, block_size());
    let mut outboard = Vec::with_capacity(SIZE_PREFIX + tree.outboard_size() as usize);
    outboard.extend_from_slice(&before.size.to_le_bytes());
    let source = Source {
        reader: reader.as_ref(),
        offset: 0,
        path,
        progress,
    };
    let root = match bao_tree::io::sync::outboard_post_order(source, tree, &mut outboard) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof || in_use(&error) => {
            return Outcome::Changed;
        }
        Err(source) => {
            return Outcome::Failed(io_error("read", &display(raw), source));
        }
    };
    match folder.backend().lstat(raw) {
        Ok(Some(after)) if after.same_version(&before) => {}
        Ok(_) => return Outcome::Changed,
        Err(error) => return Outcome::Failed(error.into_storage("stat", &display(raw))),
    }
    let content = *root.as_bytes();
    if expected.is_none_or(|expected| *expected == content)
        && let Err(error) = folder.save_outboard(&content, &outboard)
    {
        return Outcome::Failed(error);
    }
    Outcome::Hashed {
        content,
        meta: before,
    }
}

/// The stored outboard for `content`, ready to serve verified ranges from the file.
pub fn load_outboard(
    folder: &FolderHandle,
    content: &[u8; 32],
) -> Result<Option<PostOrderMemOutboard>, StorageError> {
    let Some(bytes) = folder.load_outboard(content)? else {
        return Ok(None);
    };
    let corrupt = || StorageError::Io {
        op: "parse outboard",
        path: hex(content),
        source: io::Error::new(io::ErrorKind::InvalidData, "wrong length"),
    };
    let (size, data) = bytes.split_at_checked(SIZE_PREFIX).ok_or_else(corrupt)?;
    let size = u64::from_le_bytes(size.try_into().map_err(|_| corrupt())?);
    let tree = BaoTree::new(size, block_size());
    if data.len() as u64 != tree.outboard_size() {
        return Err(corrupt());
    }
    Ok(Some(PostOrderMemOutboard {
        root: blake3::Hash::from_bytes(*content),
        tree,
        data: data.to_vec(),
    }))
}

/// A file as found on disk where some content was expected.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileVersion {
    pub path: NfcPath,
    pub size: u64,
    pub mtime_ns: i64,
}

/// What [`load_or_rebuild_outboard`] found.
pub enum Rebuilt {
    Outboard(PostOrderMemOutboard),
    /// No file there, a file whose size or mtime is not the record's, a version that failed
    /// before, or one that changed while hashed.
    Absent,
    /// This version of the file holds other content; nothing was stored.
    Mismatch(FileVersion),
}

/// The stored outboard for `content`, or else one built by hashing the file the index holds it
/// in (`expected`, its record's path, size and mtime), stored only if the file holds
/// `content`. Outboards come from scans, so content a step has just put in place has none
/// until the watcher's scan runs; serving must not wait for it. The file is hashed only when
/// its size and mtime are the record's (within the folder's mtime tolerance) and `failed` does
/// not know this version, so a changed file is never hashed for nothing.
pub fn load_or_rebuild_outboard(
    folder: &FolderHandle,
    expected: &FileVersion,
    content: &[u8; 32],
    failed: &dyn Fn(&FileVersion) -> bool,
) -> Result<Rebuilt, StorageError> {
    if let Some(outboard) = load_outboard(folder, content)? {
        return Ok(Rebuilt::Outboard(outboard));
    }
    let Some((raw, meta)) = folder.file_disk_entry(&expected.path)? else {
        return Ok(Rebuilt::Absent);
    };
    let found = FileVersion {
        path: expected.path.clone(),
        size: meta.size,
        mtime_ns: meta.mtime_ns,
    };
    let same_mtime = meta.mtime_ns.abs_diff(expected.mtime_ns) <= folder.tolerance().unsigned_abs();
    if meta.size != expected.size || !same_mtime || failed(&found) {
        return Ok(Rebuilt::Absent);
    }
    match hash_file(folder, &raw, &expected.path, &|_, _| {}, Some(content)) {
        Outcome::Hashed {
            content: hashed, ..
        } if hashed == *content => {
            Ok(load_outboard(folder, content)?.map_or(Rebuilt::Absent, Rebuilt::Outboard))
        }
        Outcome::Hashed { .. } => Ok(Rebuilt::Mismatch(found)),
        Outcome::Changed => Ok(Rebuilt::Absent),
        Outcome::Failed(error) => Err(error),
    }
}
