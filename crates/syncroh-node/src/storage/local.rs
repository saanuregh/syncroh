// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The real filesystem, on Unix. Every path is opened relative to the folder root's file
//! descriptor: on Linux with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)`,
//! elsewhere (and on kernels before 5.6) one component at a time with `openat(O_NOFOLLOW)` and
//! a device check, so no symlink is followed and no mount is entered, even if one appears
//! between a check and a use (decision 35).

use std::fs::{File, FileTimes, Permissions};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::backend::{Backend, CopyError, FileRead, FileWrite, FsError, Rename};
use super::names::split;
use super::{EntryKind, FolderHandle, FolderSettings, Meta, Storage, StorageError};

/// The local filesystem. [`LocalFs::without_exchange`] behaves as on a filesystem without
/// `renameat2` flags, such as NFS: no atomic exchange (the decision 56 fallback) and no
/// atomic no-replace rename (hard link, then unlink).
#[derive(Clone, Copy, Debug)]
pub struct LocalFs {
    exchange: bool,
}

impl Default for LocalFs {
    fn default() -> LocalFs {
        LocalFs::new()
    }
}

impl LocalFs {
    pub fn new() -> LocalFs {
        LocalFs { exchange: true }
    }

    pub fn without_exchange() -> LocalFs {
        LocalFs { exchange: false }
    }

    /// Creates the `.syncroh` marker in the existing directory `root`; an existing entry of
    /// that name is left as it is. The root itself is never created: a missing root, as an
    /// unmounted mount point's parent, stays [`StorageError::MarkerMissing`].
    pub fn create_marker(root: &Path) -> Result<(), StorageError> {
        let marker = root.join(".syncroh");
        match std::fs::create_dir(&marker) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(StorageError::MarkerMissing {
                    root: root.to_owned(),
                })
            }
            Err(error) => Err(super::io_error(
                "create",
                &marker.display().to_string(),
                error,
            )),
        }
    }
}

impl Storage for LocalFs {
    fn open_folder(
        &self,
        root: &Path,
        settings: FolderSettings,
    ) -> Result<FolderHandle, StorageError> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(root, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(StorageError::MarkerMissing {
                    root: root.to_owned(),
                });
            }
            Err(errno) => {
                return Err(super::io_error(
                    "open folder",
                    &root.display().to_string(),
                    errno.into(),
                ));
            }
        };
        let dev = rustix::fs::fstat(&fd)
            .map(|stat| meta_of(&stat).dev)
            .map_err(|errno| super::io_error("stat", &root.display().to_string(), errno.into()))?;
        let backend = LocalBackend {
            root: fd,
            dev,
            exchange: self.exchange,
        };
        FolderHandle::open(root, Arc::new(backend), settings)
    }
}

struct LocalBackend {
    root: OwnedFd,
    dev: u64,
    exchange: bool,
}

fn map_errno(errno: Errno) -> FsError {
    match errno {
        Errno::NOENT => FsError::NotFound,
        Errno::EXIST => FsError::Exists,
        Errno::NOTDIR => FsError::NotDir,
        Errno::NOTEMPTY => FsError::NotEmpty,
        Errno::LOOP => FsError::SymlinkInPath,
        Errno::XDEV => FsError::CrossesMount,
        other => FsError::Io(other.into()),
    }
}

fn unsupported_flag(errno: Errno) -> bool {
    matches!(errno, Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP)
}

fn invalid(message: &'static str) -> FsError {
    FsError::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}

/// Field types differ across platforms, so the casts are needed on some and no-ops on others.
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn meta_of(stat: &Stat) -> Meta {
    let kind = match FileType::from_raw_mode(stat.st_mode as _) {
        FileType::RegularFile => EntryKind::File,
        FileType::Directory => EntryKind::Dir,
        FileType::Symlink => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    let nanos = |secs: i64, nsec: i64| secs.saturating_mul(1_000_000_000).saturating_add(nsec);
    Meta {
        kind,
        size: stat.st_size as u64,
        mtime_ns: nanos(stat.st_mtime as i64, stat.st_mtime_nsec as i64),
        exec: (stat.st_mode as u32) & 0o100 != 0,
        dev: stat.st_dev as u64,
        ino: stat.st_ino as u64,
        ctime_ns: nanos(stat.st_ctime as i64, stat.st_ctime_nsec as i64),
    }
}

fn system_time(mtime_ns: i64) -> SystemTime {
    let offset = Duration::from_nanos(mtime_ns.unsigned_abs());
    if mtime_ns >= 0 {
        UNIX_EPOCH + offset
    } else {
        UNIX_EPOCH - offset
    }
}

fn check_component(part: &[u8]) -> Result<(), FsError> {
    if part.is_empty() || part == b"." || part == b".." {
        return Err(invalid("not a plain path component"));
    }
    Ok(())
}

impl LocalBackend {
    /// Opens `path` below the root without following symlinks or entering another filesystem.
    fn open(&self, path: &[u8], flags: OFlags) -> Result<OwnedFd, FsError> {
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::ResolveFlags;
            let resolve = ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_XDEV
                | ResolveFlags::NO_MAGICLINKS;
            let target: &[u8] = if path.is_empty() { b"." } else { path };
            for part in path.split(|&b| b == b'/').filter(|_| !path.is_empty()) {
                check_component(part)?;
            }
            match rustix::fs::openat2(&self.root, target, flags, Mode::empty(), resolve) {
                Err(Errno::NOSYS) => {}
                result => return result.map_err(map_errno),
            }
        }
        self.open_by_components(path, flags)
    }

    fn open_by_components(&self, path: &[u8], flags: OFlags) -> Result<OwnedFd, FsError> {
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if path.is_empty() {
            return rustix::fs::openat(&self.root, ".", flags, Mode::empty()).map_err(map_errno);
        }
        let parts: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
        let mut dir: Option<OwnedFd> = None;
        for (index, part) in parts.iter().enumerate() {
            check_component(part)?;
            let last = index + 1 == parts.len();
            let at = dir.as_ref().map_or(self.root.as_fd(), |fd| fd.as_fd());
            let fd = rustix::fs::openat(
                at,
                *part,
                if last { flags } else { dir_flags },
                Mode::empty(),
            )
            .map_err(map_errno)?;
            if meta_of(&rustix::fs::fstat(&fd).map_err(map_errno)?).dev != self.dev {
                return Err(FsError::CrossesMount);
            }
            if last {
                return Ok(fd);
            }
            dir = Some(fd);
        }
        unreachable!("a non-empty path has a last component")
    }

    /// The parent directory, opened, and the last component.
    fn parent<'a>(&self, path: &'a [u8]) -> Result<(OwnedFd, &'a [u8]), FsError> {
        let (dir, leaf) = split(path);
        check_component(leaf)?;
        let fd = self.open(dir, OFlags::RDONLY | OFlags::DIRECTORY)?;
        Ok((fd, leaf))
    }

    /// Opens an entry that should be a regular file; `NONBLOCK` keeps a FIFO from hanging.
    fn open_file(&self, path: &[u8], access: OFlags) -> Result<File, FsError> {
        let file = File::from(self.open(path, access | OFlags::NONBLOCK)?);
        let stat = rustix::fs::fstat(&file).map_err(map_errno)?;
        if meta_of(&stat).kind != EntryKind::File {
            return Err(invalid("not a regular file"));
        }
        Ok(file)
    }

    /// Creates a new, empty regular file; fails with [`FsError::Exists`].
    fn create_file(&self, path: &[u8]) -> Result<File, FsError> {
        let (dir, leaf) = self.parent(path)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd =
            rustix::fs::openat(&dir, leaf, flags, Mode::from_raw_mode(0o666)).map_err(map_errno)?;
        Ok(File::from(fd))
    }

    fn rename_noreplace(
        &self,
        from: (&OwnedFd, &[u8]),
        to: (&OwnedFd, &[u8]),
    ) -> Result<(), FsError> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))]
        if self.exchange {
            use rustix::fs::RenameFlags;
            match rustix::fs::renameat_with(from.0, from.1, to.0, to.1, RenameFlags::NOREPLACE) {
                Err(errno) if unsupported_flag(errno) => {}
                result => return result.map_err(map_errno),
            }
        }
        // Without `RENAME_NOREPLACE` (NFS, for one): a regular file gets a hard link at the
        // target, which fails atomically when the target exists, and then loses its old name.
        // Directories and symlinks, and files where hard links are not supported, are
        // checked and then renamed: a target created in between is replaced.
        let stat =
            rustix::fs::statat(from.0, from.1, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
        if meta_of(&stat).kind == EntryKind::File {
            match rustix::fs::linkat(from.0, from.1, to.0, to.1, AtFlags::empty()) {
                Ok(()) => {
                    return rustix::fs::unlinkat(from.0, from.1, AtFlags::empty())
                        .map_err(map_errno);
                }
                // SELinux answers `ACCESS` to Android apps, which may not create hard links, and a
                // FUSE filesystem without them answers `NOSYS`.
                Err(
                    Errno::PERM | Errno::ACCESS | Errno::OPNOTSUPP | Errno::NOSYS | Errno::MLINK,
                ) => {}
                Err(errno) => return Err(map_errno(errno)),
            }
        }
        match rustix::fs::statat(to.0, to.1, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Err(FsError::Exists),
            Err(Errno::NOENT) => {
                rustix::fs::renameat(from.0, from.1, to.0, to.1).map_err(map_errno)
            }
            Err(errno) => Err(map_errno(errno)),
        }
    }

    fn exchange(&self, from: (&OwnedFd, &[u8]), to: (&OwnedFd, &[u8])) -> Result<(), FsError> {
        if !self.exchange {
            return Err(FsError::Unsupported);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))]
        {
            use rustix::fs::RenameFlags;
            match rustix::fs::renameat_with(from.0, from.1, to.0, to.1, RenameFlags::EXCHANGE) {
                Err(errno) if unsupported_flag(errno) => Err(FsError::Unsupported),
                result => result.map_err(map_errno),
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )))]
        {
            let _ = (from, to);
            Err(FsError::Unsupported)
        }
    }
}

impl Backend for LocalBackend {
    fn lstat(&self, path: &[u8]) -> Result<Option<Meta>, FsError> {
        if path.is_empty() {
            return rustix::fs::fstat(&self.root)
                .map(|stat| Some(meta_of(&stat)))
                .map_err(map_errno);
        }
        let (dir, leaf) = match self.parent(path) {
            Ok(parent) => parent,
            Err(FsError::NotFound | FsError::NotDir) => return Ok(None),
            Err(error) => return Err(error),
        };
        match rustix::fs::statat(&dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(meta_of(&stat))),
            Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
            Err(errno) => Err(map_errno(errno)),
        }
    }

    fn list(&self, dir: &[u8]) -> Result<Vec<(Vec<u8>, Meta)>, FsError> {
        let fd = self.open(dir, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let mut entries = Vec::new();
        let mut reader = Dir::read_from(&fd).map_err(map_errno)?;
        while let Some(entry) = reader.read() {
            let entry = entry.map_err(map_errno)?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            match rustix::fs::statat(&fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => entries.push((name.to_vec(), meta_of(&stat))),
                Err(Errno::NOENT) => {}
                Err(errno) => return Err(map_errno(errno)),
            }
        }
        Ok(entries)
    }

    fn read_link(&self, path: &[u8]) -> Result<Vec<u8>, FsError> {
        let (dir, leaf) = self.parent(path)?;
        rustix::fs::readlinkat(&dir, leaf, Vec::new())
            .map(|target| target.into_bytes())
            .map_err(map_errno)
    }

    fn open_read(&self, path: &[u8]) -> Result<Box<dyn FileRead>, FsError> {
        Ok(Box::new(LocalFile(self.open_file(path, OFlags::RDONLY)?)))
    }

    fn create_new(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError> {
        Ok(Box::new(LocalFile(self.create_file(path)?)))
    }

    fn open_write(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError> {
        Ok(Box::new(LocalFile(self.open_file(path, OFlags::WRONLY)?)))
    }

    fn mkdir(&self, path: &[u8]) -> Result<(), FsError> {
        let (dir, leaf) = self.parent(path)?;
        rustix::fs::mkdirat(&dir, leaf, Mode::from_raw_mode(0o777)).map_err(map_errno)
    }

    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), FsError> {
        let (dir, leaf) = self.parent(path)?;
        rustix::fs::symlinkat(target, &dir, leaf).map_err(map_errno)
    }

    fn rename(&self, from: &[u8], to: &[u8], how: Rename) -> Result<(), FsError> {
        let (from_dir, from_leaf) = self.parent(from)?;
        let (to_dir, to_leaf) = self.parent(to)?;
        let (from, to) = ((&from_dir, from_leaf), (&to_dir, to_leaf));
        match how {
            Rename::Replace => rustix::fs::renameat(from.0, from.1, to.0, to.1).map_err(map_errno),
            Rename::NoReplace => self.rename_noreplace(from, to),
            Rename::Exchange => self.exchange(from, to),
        }
    }

    fn remove(&self, path: &[u8]) -> Result<(), FsError> {
        let (dir, leaf) = self.parent(path)?;
        let stat = rustix::fs::statat(&dir, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
        let flags = if meta_of(&stat).kind == EntryKind::Dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        rustix::fs::unlinkat(&dir, leaf, flags).map_err(map_errno)
    }

    fn set_mtime(&self, path: &[u8], mtime_ns: i64) -> Result<(), FsError> {
        let file = File::from(self.open(path, OFlags::RDONLY | OFlags::NONBLOCK)?);
        file.set_times(FileTimes::new().set_modified(system_time(mtime_ns)))
            .map_err(FsError::Io)
    }

    fn set_exec(&self, path: &[u8], exec: bool) -> Result<(), FsError> {
        let file = self.open_file(path, OFlags::RDONLY)?;
        let mode = file.metadata().map_err(FsError::Io)?.permissions().mode();
        let mode = if exec {
            mode | ((mode & 0o444) >> 2)
        } else {
            mode & !0o111
        };
        file.set_permissions(Permissions::from_mode(mode))
            .map_err(FsError::Io)
    }

    fn sync_dir(&self, dir: &[u8]) -> Result<(), FsError> {
        let fd = self.open(dir, OFlags::RDONLY | OFlags::DIRECTORY)?;
        rustix::fs::fsync(&fd).map_err(map_errno)
    }

    /// `io::copy` between two files uses `copy_file_range` on Linux, which reflinks on
    /// filesystems that can, and falls back to reading and writing elsewhere.
    fn copy_file(&self, from: &[u8], to: &[u8]) -> Result<u64, CopyError> {
        let mut source = self
            .open_file(from, OFlags::RDONLY)
            .map_err(CopyError::Open)?;
        let mut target = self.create_file(to).map_err(CopyError::Create)?;
        let copied = io::copy(&mut source, &mut target).and_then(|copied| {
            target.sync_all()?;
            Ok(copied)
        });
        drop(target);
        copied.map_err(|error| {
            if let Err(remove) = self.remove(to) {
                tracing::debug!(?remove, "removing a failed copy's target");
            }
            CopyError::Copy(error)
        })
    }
}

struct LocalFile(File);

impl FileRead for LocalFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.0.read_at(buf, offset)
    }

    fn meta(&self) -> io::Result<Meta> {
        rustix::fs::fstat(&self.0)
            .map(|stat| meta_of(&stat))
            .map_err(io::Error::from)
    }

    fn as_file(&self) -> Option<&File> {
        Some(&self.0)
    }
}

impl FileWrite for LocalFile {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.0.write_all_at(data, offset)
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.0.metadata()?.len())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }

    fn as_file(&self) -> Option<&File> {
        Some(&self.0)
    }
}
