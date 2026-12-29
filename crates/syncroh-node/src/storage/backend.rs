// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The filesystem primitives the steps are written over. Paths are raw bytes relative to the
//! folder root with `/` separators, already spelled as on disk; the empty path is the root. No
//! primitive follows a symlink or leaves the folder's filesystem.

use std::fs::File;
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

/// Why [`Backend::copy_file`] failed, by step, so callers can name the path that failed.
#[derive(Debug)]
pub(crate) enum CopyError {
    /// Opening the source failed.
    Open(FsError),
    /// Creating the target failed; nothing was created.
    Create(FsError),
    /// Copying or syncing failed; the partial target was removed.
    Copy(io::Error),
}

pub(crate) trait FileRead: Send {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
    /// The open file's metadata (`fstat`).
    fn meta(&self) -> io::Result<Meta>;
    /// The open file, when it is a local one, for [`copy_into`].
    fn as_file(&self) -> Option<&File> {
        None
    }
}

pub(crate) trait FileWrite: Send {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    fn len(&self) -> io::Result<u64>;
    fn sync(&mut self) -> io::Result<()>;
    /// The open file, when it is a local one, for [`copy_into`].
    fn as_file(&self) -> Option<&File> {
        None
    }
}

pub(crate) trait Backend: Send + Sync {
    /// `None` when the entry or a parent is missing, or a parent is not a directory.
    fn lstat(&self, path: &[u8]) -> Result<Option<Meta>, FsError>;
    /// Every entry in a directory except `.` and `..`, with its metadata.
    fn list(&self, dir: &[u8]) -> Result<Vec<(Vec<u8>, Meta)>, FsError>;
    /// The entries of a directory whose name is `wanted`. A backend overrides it where reading
    /// each entry's metadata costs far more than its name.
    fn list_matching(
        &self,
        dir: &[u8],
        wanted: &dyn Fn(&[u8]) -> bool,
    ) -> Result<Vec<(Vec<u8>, Meta)>, FsError> {
        let mut entries = self.list(dir)?;
        entries.retain(|(name, _)| wanted(name));
        Ok(entries)
    }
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
    /// False where [`Rename::Exchange`] is known to be [`FsError::Unsupported`], so that nothing
    /// is staged for it.
    fn may_exchange(&self) -> bool {
        true
    }
    /// Removes a file, a symlink or an empty directory.
    fn remove(&self, path: &[u8]) -> Result<(), FsError>;
    /// Sets the mtime of a file or directory.
    fn set_mtime(&self, path: &[u8], mtime_ns: i64) -> Result<(), FsError>;
    /// Sets or clears the execute bits of a file, where it has read bits.
    fn set_exec(&self, path: &[u8], exec: bool) -> Result<(), FsError>;
    fn sync_dir(&self, dir: &[u8]) -> Result<(), FsError>;
    /// Copies the regular file `from` to a new file `to` (created as by
    /// [`Backend::create_new`]), syncs it and returns the bytes copied. The copy may share
    /// extents with the source where the filesystem can (reflink); callers that need the
    /// content to match must hash the copy.
    fn copy_file(&self, from: &[u8], to: &[u8]) -> Result<u64, CopyError>;
}

/// Whether a file could not be read because another program has it open, which passes. Only
/// Windows lets one program keep others out.
pub(crate) fn in_use(error: &io::Error) -> bool {
    #[cfg(windows)]
    return syncroh_windows::fs::in_use(error);
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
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

/// Copies `source`, up to `limit` bytes, into the new, empty `target`, which may belong to
/// another folder, and returns the bytes copied. Between two local files this is `io::copy`,
/// which uses `copy_file_range` on Linux (a reflink where the filesystem can); otherwise it
/// reads and writes. The caller syncs and checks the copy.
pub(crate) fn copy_into(
    source: &dyn FileRead,
    target: &mut dyn FileWrite,
    limit: u64,
) -> io::Result<u64> {
    if let (Some(from), Some(mut to)) = (source.as_file(), target.as_file()) {
        return io::copy(&mut io::Read::take(from, limit), &mut to);
    }
    let mut buffer = vec![0u8; COPY_BUFFER];
    let mut offset = 0u64;
    while offset < limit {
        let want =
            usize::try_from(limit - offset).map_or(COPY_BUFFER, |left| left.min(COPY_BUFFER));
        let read = source.read_at(&mut buffer[..want], offset)?;
        if read == 0 {
            break;
        }
        target.write_at(offset, &buffer[..read])?;
        offset += read as u64;
    }
    Ok(offset)
}

const COPY_BUFFER: usize = 1 << 20;

/// Creates a new file holding `data` and syncs it.
pub(crate) fn write_new(backend: &dyn Backend, path: &[u8], data: &[u8]) -> Result<(), FsError> {
    let mut file = backend.create_new(path)?;
    file.write_at(0, data)
        .and_then(|()| file.sync())
        .map_err(FsError::Io)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::storage::{FolderHandle, FolderSettings, LocalFs, MemFs, Storage};

    fn memory_folder() -> FolderHandle {
        let fs = MemFs::new();
        let root = Path::new("/folder");
        fs.user_create_dir(root, ".syncroh").unwrap();
        fs.open_folder(root, FolderSettings::default()).unwrap()
    }

    /// Runs `check` against a memory folder and a local one.
    fn on_each_backend(check: impl Fn(&dyn Backend)) {
        check(memory_folder().backend());
        let root = tempfile::tempdir().unwrap();
        LocalFs::create_marker(root.path()).unwrap();
        let folder = LocalFs::new()
            .open_folder(root.path(), FolderSettings::default())
            .unwrap();
        check(folder.backend());
    }

    #[test]
    fn copy_file_copies_bytes_and_returns_the_size() {
        on_each_backend(|backend| {
            let data: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
            write_new(backend, b"source", &data).unwrap();
            assert_eq!(backend.copy_file(b"source", b"copy").unwrap(), 300_000);
            assert_eq!(read_all(backend, b"copy").unwrap(), data);
            write_new(backend, b"empty", b"").unwrap();
            assert_eq!(backend.copy_file(b"empty", b"empty-copy").unwrap(), 0);
            assert_eq!(read_all(backend, b"empty-copy").unwrap(), b"");
        });
    }

    #[test]
    fn copy_file_refuses_an_existing_target() {
        on_each_backend(|backend| {
            write_new(backend, b"source", b"new").unwrap();
            write_new(backend, b"target", b"old").unwrap();
            let result = backend.copy_file(b"source", b"target");
            assert!(
                matches!(result, Err(CopyError::Create(FsError::Exists))),
                "{result:?}"
            );
            assert_eq!(read_all(backend, b"target").unwrap(), b"old");
        });
    }

    #[test]
    fn copy_file_refuses_symlinks_and_dot_dot() {
        on_each_backend(|backend| {
            backend.mkdir(b"dir").unwrap();
            write_new(backend, b"dir/source", b"bytes").unwrap();
            for (target, link) in [(&b"dir"[..], &b"link"[..]), (b"dir/source", b"file-link")] {
                match backend.symlink(target, link) {
                    Ok(()) => {}
                    // Without the links their names are missing, which must be refused too.
                    Err(FsError::Unsupported) if cfg!(windows) => {}
                    Err(error) => panic!("{error:?}"),
                }
            }
            for (from, to) in [
                (&b"file-link"[..], &b"copy"[..]),
                (b"link/source", b"copy"),
                (b"dir/source", b"link/copy"),
                (b"dir/../dir/source", b"copy"),
                (b"dir/source", b"dir/../copy"),
            ] {
                let result = backend.copy_file(from, to);
                assert!(result.is_err(), "{from:?} -> {to:?}: {result:?}");
            }
            // A symlinked parent opened as a directory without following may report `NotDir`:
            // for the target on every unix, and for the source where `openat2` is missing.
            for (from, to) in [
                (&b"file-link"[..], &b"copy"[..]),
                (b"link/source", b"copy"),
                (b"dir/source", b"link/copy"),
            ] {
                let result = backend.copy_file(from, to);
                assert!(
                    matches!(
                        result,
                        Err(CopyError::Open(FsError::SymlinkInPath | FsError::NotDir)
                            | CopyError::Create(FsError::SymlinkInPath | FsError::NotDir))
                    ) || cfg!(windows),
                    "{from:?} -> {to:?}: {result:?}"
                );
            }
            assert_eq!(backend.lstat(b"copy").unwrap(), None);
            assert_eq!(backend.lstat(b"dir/copy").unwrap(), None);
        });
    }

    #[test]
    fn copy_file_without_a_source_creates_nothing() {
        on_each_backend(|backend| {
            let result = backend.copy_file(b"missing", b"copy");
            assert!(
                matches!(result, Err(CopyError::Open(FsError::NotFound))),
                "{result:?}"
            );
            assert_eq!(backend.lstat(b"copy").unwrap(), None);
        });
    }
}
