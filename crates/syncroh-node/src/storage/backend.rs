// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The filesystem primitives the steps are written over. Paths are raw bytes relative to the
//! folder root with `/` separators, already spelled as on disk; the empty path is the root. No
//! primitive follows a symlink or leaves the folder's filesystem.

use std::io;

use super::{Meta, StorageError, io_error};

#[derive(Debug)]
pub(crate) enum FsError {
    NotFound,
    Exists,
    NotDir,
    NotEmpty,
    /// A path component is a symlink.
    SymlinkInPath,
    /// The path leaves the folder's filesystem.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only the unix backend detects mounts")
    )]
    CrossesMount,
    /// The filesystem cannot do this kind of rename.
    Unsupported,
    Io(io::Error),
}

impl FsError {
    pub(crate) fn into_storage(self, op: &'static str, path: &str) -> StorageError {
        use super::Refusal;
        let refused = |reason| StorageError::Refused {
            path: path.to_owned(),
            reason,
        };
        match self {
            FsError::SymlinkInPath => refused(Refusal::SymlinkInPath),
            FsError::CrossesMount => refused(Refusal::CrossesMount),
            FsError::NotDir => refused(Refusal::ParentNotDirectory),
            FsError::NotFound => io_error(op, path, io::ErrorKind::NotFound.into()),
            FsError::Exists => io_error(op, path, io::ErrorKind::AlreadyExists.into()),
            FsError::NotEmpty => io_error(op, path, io::ErrorKind::DirectoryNotEmpty.into()),
            FsError::Unsupported => io_error(op, path, io::ErrorKind::Unsupported.into()),
            FsError::Io(source) => io_error(op, path, source),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rename {
    /// Fails with [`FsError::Exists`] when the target exists.
    NoReplace,
    /// Swaps two existing entries atomically; [`FsError::Unsupported`] where the filesystem
    /// cannot.
    Exchange,
    /// Replaces a target file; used only inside `.syncroh`.
    Replace,
}

pub(crate) trait FileRead: Send {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
    /// The open file's metadata (`fstat`).
    fn meta(&self) -> io::Result<Meta>;
}

pub(crate) trait FileWrite: Send {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    fn len(&self) -> io::Result<u64>;
    fn sync(&mut self) -> io::Result<()>;
}

pub(crate) trait Backend: Send + Sync {
    /// `None` when the entry or a parent is missing, or a parent is not a directory.
    fn lstat(&self, path: &[u8]) -> Result<Option<Meta>, FsError>;
    /// Every entry in a directory except `.` and `..`, with its metadata.
    fn list(&self, dir: &[u8]) -> Result<Vec<(Vec<u8>, Meta)>, FsError>;
    fn read_link(&self, path: &[u8]) -> Result<Vec<u8>, FsError>;
    /// Opens a regular file for reading.
    fn open_read(&self, path: &[u8]) -> Result<Box<dyn FileRead>, FsError>;
    /// Creates a new, empty file; fails with [`FsError::Exists`].
    fn create_new(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError>;
    /// Opens an existing regular file for writing.
    fn open_write(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError>;
    fn mkdir(&self, path: &[u8]) -> Result<(), FsError>;
    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), FsError>;
    fn rename(&self, from: &[u8], to: &[u8], how: Rename) -> Result<(), FsError>;
    /// Removes a file, a symlink or an empty directory.
    fn remove(&self, path: &[u8]) -> Result<(), FsError>;
    /// Sets the mtime of a file or directory.
    fn set_mtime(&self, path: &[u8], mtime_ns: i64) -> Result<(), FsError>;
    /// Sets or clears the execute bits of a file, where it has read bits.
    fn set_exec(&self, path: &[u8], exec: bool) -> Result<(), FsError>;
    fn sync_dir(&self, dir: &[u8]) -> Result<(), FsError>;
}

/// Reads a whole regular file.
pub(crate) fn read_all(backend: &dyn Backend, path: &[u8]) -> Result<Vec<u8>, FsError> {
    let reader = backend.open_read(path)?;
    let size = reader.meta().map_err(FsError::Io)?.size;
    let mut data = vec![0u8; usize::try_from(size).unwrap_or(usize::MAX)];
    let mut filled = 0;
    while filled < data.len() {
        match reader.read_at(&mut data[filled..], filled as u64) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) => return Err(FsError::Io(error)),
        }
    }
    data.truncate(filled);
    Ok(data)
}

/// Creates a new file holding `data` and syncs it.
pub(crate) fn write_new(backend: &dyn Backend, path: &[u8], data: &[u8]) -> Result<(), FsError> {
    let mut file = backend.create_new(path)?;
    file.write_at(0, data)
        .and_then(|()| file.sync())
        .map_err(FsError::Io)
}
