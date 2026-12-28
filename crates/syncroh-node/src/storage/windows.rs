// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The real filesystem, on Windows. Every path is opened one component at a time below the
//! folder root's handle, and every component's reparse tag is checked, so no link is followed
//! and no junction or mount point is entered (decision 35).
//!
//! What cannot be seen is never reported as gone, since a scan would publish that as a delete:
//!
//! - Junctions, mount points and reparse points syncroh does not know have another [`Meta::dev`],
//!   as a mounted filesystem has on Unix, so scans stop there and steps are refused.
//! - Files and directories that are only in the cloud keep their metadata, and fail to open:
//!   reading one would download it.
//! - An entry that cannot be opened is listed with what the directory says about it.
//!
//! Other programs often have a file open for a moment, virus scanners above all, and Windows
//! then refuses to rename, replace, delete or write it. Those operations are tried for
//! [`BUSY_FOR`]; a file still in use then fails the step or is hashed by a later scan.

use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::path::Path;
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use syncroh_windows::fs::{self as win, Access, Kind, Name, New, Reparse, Stat, Traits};

use super::backend::{Backend, CopyError, FileRead, FileWrite, FsError, Rename, copy_into};
use super::{
    EntryKind, FolderHandle, FolderSettings, MARKER, Meta, Storage, StorageError, io_error,
};

/// How long a file in use by another program is tried again. Storage runs on threads that may
/// block.
const BUSY_FOR: Duration = Duration::from_secs(2);
const FIRST_PAUSE: Duration = Duration::from_millis(10);
const LONGEST_PAUSE: Duration = Duration::from_millis(200);

/// The local filesystem. Windows has no atomic exchange, so every replace moves the old file to
/// the trash first (the decision 56 fallback).
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalFs;

impl LocalFs {
    pub fn new() -> LocalFs {
        LocalFs
    }

    /// The same as [`LocalFs::new`]; it exists for the systems that have an atomic exchange.
    pub fn without_exchange() -> LocalFs {
        LocalFs
    }

    /// Creates the `.syncroh` marker, hidden, in the existing directory `root`; an existing
    /// entry of that name is left as it is. The root itself is never created: a missing root,
    /// as on a drive that is not plugged in, stays [`StorageError::MarkerMissing`].
    pub fn create_marker(root: &Path) -> Result<(), StorageError> {
        let dir = open_root(root)?;
        let marker = new_name(MARKER).map_err(|error| error.into_storage("create", ".syncroh"))?;
        match win::create(&dir, &marker, New::HiddenDir) {
            Ok(_) | Err(win::Error::Exists) => Ok(()),
            Err(error) => {
                let path = root.join(".syncroh").display().to_string();
                Err(map(error).into_storage("create", &path))
            }
        }
    }
}

impl Storage for LocalFs {
    fn open_folder(
        &self,
        root: &Path,
        settings: FolderSettings,
    ) -> Result<FolderHandle, StorageError> {
        static EXPOSE: Once = Once::new();
        EXPOSE.call_once(|| {
            if !win::expose_placeholders() {
                tracing::warn!(
                    "Windows may hide which files are only in the cloud, so scans may download them"
                );
            }
        });
        let dir = open_root(root)?;
        let volume = win::stat(&dir)
            .map_err(|error| io_error("stat", &root.display().to_string(), error))?
            .volume;
        FolderHandle::open(root, Arc::new(LocalBackend { root: dir, volume }), settings)
    }
}

/// Opens a folder's root and checks that it is on a filesystem whose renames and file ids
/// storage can rely on. FAT changes a file's id when it is renamed, and what a network share
/// says about itself is up to the server.
fn open_root(root: &Path) -> Result<File, StorageError> {
    let shown = root.display().to_string();
    let fail = |op, error| io_error(op, &shown, error);
    let dir = match win::open_root(root) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(StorageError::MarkerMissing {
                root: root.to_owned(),
            });
        }
        Err(error) => return Err(fail("open folder", error)),
    };
    let traits = win::traits(&dir).map_err(|error| fail("stat", error))?;
    if traits.kind != Kind::Dir {
        return Err(fail("open folder", io::ErrorKind::NotADirectory.into()));
    }
    if traits.cloud_only {
        return Err(fail("open folder", cloud_only()));
    }
    let name = win::filesystem_name(&dir)
        .map_err(|error| map(error).into_storage("identify the filesystem of", &shown))?;
    let remote = win::is_remote(&dir)
        .map_err(|error| map(error).into_storage("identify the filesystem of", &shown))?;
    if remote || !["NTFS", "ReFS"].contains(&name.as_str()) {
        let place = if remote {
            "a network drive".to_owned()
        } else {
            format!("a drive formatted as {name}")
        };
        return Err(fail(
            "open folder",
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "syncroh needs an NTFS or ReFS drive in this computer, and this is {place}"
                ),
            ),
        ));
    }
    Ok(dir)
}

struct LocalBackend {
    root: File,
    volume: u64,
}

fn map(error: win::Error) -> FsError {
    match error {
        win::Error::NotFound => FsError::NotFound,
        win::Error::Exists => FsError::Exists,
        win::Error::NotADirectory => FsError::NotDir,
        win::Error::NotEmpty => FsError::NotEmpty,
        win::Error::Other { source, .. } => FsError::Io(source),
    }
}

fn cloud_only() -> io::Error {
    io::Error::other("it is only in the cloud, not on this computer")
}

fn invalid(message: &'static str) -> FsError {
    FsError::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}

/// Tries `attempt` again while another program may be in the way, for at most [`BUSY_FOR`].
fn while_busy<T>(mut attempt: impl FnMut() -> Result<T, win::Error>) -> Result<T, FsError> {
    let deadline = Instant::now() + BUSY_FOR;
    let mut pause = FIRST_PAUSE;
    loop {
        match attempt() {
            Err(error) if error.is_busy() && Instant::now() + pause < deadline => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
            result => return result.map_err(map),
        }
    }
}

/// The name of an entry to create.
fn new_name(part: &[u8]) -> Result<Name, FsError> {
    Name::from_bytes(part).map_err(|error| FsError::Io(error.into()))
}

/// The name of an entry to find in `dir`. A name that Windows cannot hold is missing, unless
/// another system wrote it to this disk: then it is there and cannot be opened.
fn existing_name(dir: &File, part: &[u8]) -> Result<Name, FsError> {
    match Name::from_bytes(part) {
        Ok(name) => Ok(name),
        Err(win::NameError::Invalid) if !list(dir)?.iter().any(|entry| entry.name == part) => {
            Err(FsError::NotFound)
        }
        Err(error) => Err(FsError::Io(error.into())),
    }
}

fn list(dir: &File) -> Result<Vec<win::Listed>, FsError> {
    // The handle may be shared, and a listing belongs to one handle.
    let dir = win::reopen_dir(dir, Access::List).map_err(map)?;
    win::list(&dir).map_err(map)
}

/// Whether storage may move, change or delete the entry itself.
fn check_not_foreign(traits: Traits) -> Result<(), FsError> {
    match traits.kind {
        Kind::File | Kind::Dir | Kind::Symlink => Ok(()),
        Kind::Foreign { .. } => Err(FsError::CrossesMount),
    }
}

/// Opens the file or directory `name` for its content, refusing links, what is behind another
/// reparse point, and what would have to be downloaded.
fn open_content(dir: &File, name: &Name, access: Access) -> Result<(File, Traits), FsError> {
    let open = |reparse| match access {
        Access::Write => while_busy(|| win::open(dir, name, access, reparse)),
        _ => win::open(dir, name, access, reparse).map_err(map),
    };
    let entry = open(Reparse::Open)?;
    let traits = win::traits(&entry).map_err(FsError::Io)?;
    match traits.kind {
        Kind::File | Kind::Dir => {}
        Kind::Symlink => return Err(FsError::SymlinkInPath),
        Kind::Foreign { .. } => return Err(FsError::CrossesMount),
    }
    if traits.cloud_only {
        return Err(FsError::Io(cloud_only()));
    }
    if !traits.cloud {
        return Ok((entry, traits));
    }
    // The storage program's filter must see the file opened as any program would open it. That
    // follows a link put there meanwhile, so the file opened must be the one checked.
    let content = open(Reparse::Follow)?;
    let checked = win::stat(&entry).map_err(FsError::Io)?;
    let opened = win::stat(&content).map_err(FsError::Io)?;
    if (checked.volume, checked.id) != (opened.volume, opened.id) {
        return Err(FsError::Io(io::Error::other(
            "it was replaced while it was opened",
        )));
    }
    if opened.traits.cloud_only {
        return Err(FsError::Io(cloud_only()));
    }
    Ok((content, traits))
}

/// Opens the entry `name` itself and changes its name or deletes it, trying again while another
/// program is in the way.
fn change_entry(
    dir: &File,
    name: &Name,
    change: impl Fn(&File) -> Result<(), win::Error>,
) -> Result<(), FsError> {
    while_busy(|| {
        let file = win::open(dir, name, Access::Delete, Reparse::Open)?;
        let checked = win::traits(&file)
            .map_err(FsError::Io)
            .and_then(check_not_foreign);
        match checked {
            Ok(()) => change(&file).map(Ok),
            Err(error) => Ok(Err(error)),
        }
    })?
}

fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => (&path[..slash], &path[slash + 1..]),
        None => (&path[..0], path),
    }
}

/// Inside `.syncroh`, where storage owns every entry.
fn is_metadata(path: &[u8]) -> bool {
    path.strip_prefix(MARKER)
        .is_some_and(|rest| rest.starts_with(b"/"))
}

/// The kind storage works with, and whether the entry is not part of this filesystem. Never
/// [`EntryKind::Other`]: a scan takes such an entry for the end of whatever was synced there.
fn entry_kind(traits: Traits) -> (EntryKind, bool) {
    match traits.kind {
        Kind::File => (EntryKind::File, false),
        Kind::Dir => (EntryKind::Dir, false),
        Kind::Symlink => (EntryKind::Symlink, false),
        Kind::Foreign { dir: true } => (EntryKind::Dir, true),
        Kind::Foreign { dir: false } => (EntryKind::File, true),
    }
}

/// [`Meta::dev`] for an entry on `volume`; a foreign one gets a number no entry there has.
fn dev(volume: u64, foreign: bool) -> u64 {
    if foreign { !volume } else { volume }
}

fn meta_of(stat: &Stat) -> Meta {
    let (kind, foreign) = entry_kind(stat.traits);
    Meta {
        kind,
        size: stat.size,
        mtime_ns: stat.written_ns,
        exec: false,
        dev: dev(stat.volume, foreign),
        ino: stat.id,
        ctime_ns: stat.changed_ns,
    }
}

impl LocalBackend {
    /// What a directory says about an entry that was not opened. It may be out of date, so its
    /// change time matches no earlier hash, and never counts as old.
    fn listed_meta(&self, entry: &win::Listed) -> Meta {
        let (kind, foreign) = entry_kind(entry.traits);
        Meta {
            kind,
            size: entry.size,
            mtime_ns: entry.written_ns,
            exec: false,
            dev: dev(self.volume, foreign || entry.on_demand),
            ino: 0,
            ctime_ns: i64::MAX,
        }
    }

    /// Opens the directory `path` below the root.
    fn dir(&self, path: &[u8], access: Access) -> Result<File, FsError> {
        if path.is_empty() {
            return win::reopen_dir(&self.root, access).map_err(map);
        }
        let mut dir: Option<File> = None;
        for part in path.split(|&b| b == b'/') {
            let at = dir.as_ref().unwrap_or(&self.root);
            let name = existing_name(at, part)?;
            let (next, traits) = open_content(at, &name, access)?;
            if traits.kind != Kind::Dir {
                return Err(FsError::NotDir);
            }
            dir = Some(next);
        }
        dir.ok_or(FsError::NotFound)
    }

    /// The parent directory, opened, and the last component.
    fn parent<'a>(&self, path: &'a [u8]) -> Result<(File, &'a [u8]), FsError> {
        let (dir, leaf) = split(path);
        Ok((self.dir(dir, Access::Traverse)?, leaf))
    }

    /// Opens the entry itself, a link included, for its metadata.
    fn open_entry(&self, path: &[u8], access: Access) -> Result<File, FsError> {
        let (dir, leaf) = self.parent(path)?;
        let name = existing_name(&dir, leaf)?;
        win::open(&dir, &name, access, Reparse::Open).map_err(map)
    }

    fn open_file(&self, path: &[u8], access: Access) -> Result<File, FsError> {
        let (dir, leaf) = self.parent(path)?;
        let name = existing_name(&dir, leaf)?;
        let (file, traits) = open_content(&dir, &name, access)?;
        if traits.kind != Kind::File {
            return Err(invalid("not a regular file"));
        }
        Ok(file)
    }

    fn create_file(&self, path: &[u8]) -> Result<LocalFile, FsError> {
        let (dir, leaf) = self.parent(path)?;
        let name = new_name(leaf)?;
        while_busy(|| win::create(&dir, &name, New::File)).map(LocalFile)
    }

    /// The metadata of one listed entry. One that cannot be opened is still reported, even when
    /// it seems to be gone by now: whoever opens it finds out, and a scan then looks again.
    fn meta_in(&self, dir: &File, entry: &win::Listed) -> Meta {
        let Ok(name) = Name::from_bytes(&entry.name) else {
            return self.listed_meta(entry);
        };
        if entry.on_demand {
            return self.listed_meta(entry);
        }
        let stat = win::open(dir, &name, Access::Attributes, Reparse::Open)
            .map_err(map)
            .and_then(|file| win::stat(&file).map_err(FsError::Io));
        match stat {
            Ok(stat) => meta_of(&stat),
            Err(error) => {
                let name = String::from_utf8_lossy(&entry.name);
                tracing::debug!(%name, ?error, "an entry cannot be opened");
                self.listed_meta(entry)
            }
        }
    }
}

impl Backend for LocalBackend {
    fn lstat(&self, path: &[u8]) -> Result<Option<Meta>, FsError> {
        let file = if path.is_empty() {
            win::reopen_dir(&self.root, Access::Attributes).map_err(map)
        } else {
            self.open_entry(path, Access::Attributes)
        };
        match file {
            Ok(file) => {
                let stat = win::stat(&file).map_err(FsError::Io)?;
                Ok(Some(meta_of(&stat)))
            }
            Err(FsError::NotFound | FsError::NotDir) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn list(&self, dir: &[u8]) -> Result<Vec<(Vec<u8>, Meta)>, FsError> {
        self.list_matching(dir, &|_| true)
    }

    /// Each entry is opened, since a directory's own copy of its entries' metadata can be out of
    /// date; only the wanted ones are, since that takes far longer than listing.
    fn list_matching(
        &self,
        dir: &[u8],
        wanted: &dyn Fn(&[u8]) -> bool,
    ) -> Result<Vec<(Vec<u8>, Meta)>, FsError> {
        let dir = self.dir(dir, Access::List)?;
        let entries = win::list(&dir).map_err(map)?;
        Ok(entries
            .into_iter()
            .filter(|entry| wanted(&entry.name))
            .map(|entry| {
                let meta = self.meta_in(&dir, &entry);
                (entry.name, meta)
            })
            .collect())
    }

    fn read_link(&self, path: &[u8]) -> Result<Vec<u8>, FsError> {
        let link = self.open_entry(path, Access::Attributes)?;
        win::read_link(&link).map_err(FsError::Io)
    }

    fn open_read(&self, path: &[u8]) -> Result<Box<dyn FileRead>, FsError> {
        Ok(Box::new(LocalFile(self.open_file(path, Access::Read)?)))
    }

    fn create_new(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError> {
        Ok(Box::new(self.create_file(path)?))
    }

    fn open_write(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError> {
        Ok(Box::new(LocalFile(self.open_file(path, Access::Write)?)))
    }

    fn mkdir(&self, path: &[u8]) -> Result<(), FsError> {
        let (dir, leaf) = self.parent(path)?;
        let name = new_name(leaf)?;
        while_busy(|| win::create(&dir, &name, New::Dir)).map(drop)
    }

    /// Creating symlinks needs a privilege ordinary users do not have, so incoming ones are
    /// listed instead ([`Target::no_symlinks`](syncroh_core::paths::Target::no_symlinks)).
    fn symlink(&self, _target: &[u8], _path: &[u8]) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    fn rename(&self, from: &[u8], to: &[u8], how: Rename) -> Result<(), FsError> {
        let replace = match how {
            Rename::NoReplace => false,
            Rename::Replace => true,
            Rename::Exchange => return Err(FsError::Unsupported),
        };
        let (to_dir, to_leaf) = self.parent(to)?;
        let to_name = new_name(to_leaf)?;
        let (from_dir, from_leaf) = self.parent(from)?;
        let from_name = existing_name(&from_dir, from_leaf)?;
        change_entry(&from_dir, &from_name, |file| {
            win::rename(file, &to_dir, &to_name, replace)
        })
    }

    /// Read-only entries go only inside `.syncroh`, where they are old versions of the user's
    /// files.
    fn remove(&self, path: &[u8]) -> Result<(), FsError> {
        let (dir, leaf) = self.parent(path)?;
        let name = existing_name(&dir, leaf)?;
        change_entry(&dir, &name, |file| win::delete(file, is_metadata(path)))
    }

    fn set_mtime(&self, path: &[u8], mtime_ns: i64) -> Result<(), FsError> {
        let file = self.open_entry(path, Access::WriteAttributes)?;
        let traits = win::traits(&file).map_err(FsError::Io)?;
        if traits.kind == Kind::Symlink {
            return Err(FsError::SymlinkInPath);
        }
        check_not_foreign(traits)?;
        win::set_written(&file, mtime_ns).map_err(map)
    }

    /// Windows has no exec bit, so this does nothing and [`Meta::exec`] is never set; the probe
    /// at open then finds [`Target::no_exec_bit`](syncroh_core::paths::Target::no_exec_bit).
    fn set_exec(&self, _path: &[u8], _exec: bool) -> Result<(), FsError> {
        Ok(())
    }

    /// Best effort: Windows documents no way to make a rename durable. NTFS keeps its own
    /// journal, so a power cut leaves the old or the new name, never a broken directory, and
    /// flushing a directory writes that journal out where the filesystem allows it. A failure
    /// only means that the last steps before a power cut may be undone together.
    fn sync_dir(&self, dir: &[u8]) -> Result<(), FsError> {
        let opened = self.dir(dir, Access::Traverse)?;
        let flushed = win::reopen_dir(&opened, Access::FlushDir)
            .map_err(map)
            .and_then(|dir| dir.sync_all().map_err(FsError::Io));
        if let Err(error) = flushed {
            let dir = String::from_utf8_lossy(dir);
            tracing::debug!(%dir, ?error, "the directory was not flushed");
        }
        Ok(())
    }

    fn copy_file(&self, from: &[u8], to: &[u8]) -> Result<u64, CopyError> {
        let source = self
            .open_file(from, Access::Read)
            .map(LocalFile)
            .map_err(CopyError::Open)?;
        let mut target = self.create_file(to).map_err(CopyError::Create)?;
        let copied = copy_into(&source, &mut target, u64::MAX).and_then(|copied| {
            target.sync()?;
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
        self.0.seek_read(buf, offset)
    }

    fn meta(&self) -> io::Result<Meta> {
        win::stat(&self.0).map(|stat| meta_of(&stat))
    }
}

impl FileWrite for LocalFile {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut done = 0;
        while done < data.len() {
            match self.0.seek_write(&data[done..], offset + done as u64)? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                written => done += written,
            }
        }
        Ok(())
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.0.metadata()?.len())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}
