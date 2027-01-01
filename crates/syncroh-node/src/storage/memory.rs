// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders kept in memory, for tests. Each root is its own tree; the `user_*` methods change a
//! folder the way a user would, behind storage's back. Exchange, exec bits and symlinks can be
//! switched off, to run as on a filesystem without them, and renames can be made to fail.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

mod tree;

use super::backend::{Backend, CopyError, FileRead, FileWrite, FsError, Rename};
use super::{FolderHandle, FolderSettings, Meta, Storage, StorageError};
use crate::sync_util::lock;
use tree::{Data, Node, Tree, is_below, now_ns};

/// What the filesystem a [`MemFs`] stands for cannot do.
#[derive(Clone, Copy, Debug, Default)]
struct Missing {
    exchange: bool,
    exec_bit: bool,
    symlinks: bool,
    special_chars: bool,
}

/// In-memory folders keyed by root path. Clones share the folders.
#[derive(Clone, Debug, Default)]
pub struct MemFs {
    trees: Arc<Mutex<BTreeMap<PathBuf, Arc<Mutex<Tree>>>>>,
    missing: Missing,
}

impl MemFs {
    pub fn new() -> MemFs {
        MemFs::default()
    }

    /// The same folders, but renames cannot exchange, so replaces use the fallback sequence.
    pub fn without_exchange(&self) -> MemFs {
        self.lacking(|missing| missing.exchange = true)
    }

    /// The same folders on a filesystem without exec bits, as FAT: setting one succeeds and
    /// changes nothing.
    pub fn without_exec_bit(&self) -> MemFs {
        self.lacking(|missing| missing.exec_bit = true)
    }

    /// The same folders on a filesystem where symlinks cannot be created, as FAT.
    pub fn without_symlinks(&self) -> MemFs {
        self.lacking(|missing| missing.symlinks = true)
    }

    /// The same folders on a filesystem that refuses names with a `?`, as Android's shared storage.
    pub fn without_special_chars(&self) -> MemFs {
        self.lacking(|missing| missing.special_chars = true)
    }

    fn lacking(&self, change: impl FnOnce(&mut Missing)) -> MemFs {
        let mut fs = self.clone();
        change(&mut fs.missing);
        fs
    }

    /// Makes one rename in the folder at `root` fail with `error` and change nothing: the next
    /// whose target path ends with `target`. Calls add up, so two make two renames fail.
    /// [`io::ErrorKind::AlreadyExists`] fails it as a taken target does.
    pub fn fail_next_rename(&self, root: &Path, target: impl AsRef<[u8]>, error: io::ErrorKind) {
        let failure = (target.as_ref().to_vec(), error);
        lock(&self.tree(root)).failing_renames.push(failure);
    }

    fn tree(&self, root: &Path) -> Arc<Mutex<Tree>> {
        let mut trees = lock(&self.trees);
        trees
            .entry(root.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(Tree::new())))
            .clone()
    }

    /// Creates an empty directory, as a user would; `user_create_dir(root, ".syncroh")` makes
    /// a folder.
    pub fn user_create_dir(&self, root: &Path, path: impl AsRef<[u8]>) -> io::Result<()> {
        let tree = self.tree(root);
        let result = lock(&tree).create(path.as_ref(), Data::Dir);
        result.map_err(into_io)
    }

    /// Writes a file with this content and mtime, replacing a file already there.
    pub fn user_write(
        &self,
        root: &Path,
        path: impl AsRef<[u8]>,
        bytes: &[u8],
        mtime_ns: i64,
    ) -> io::Result<()> {
        let tree = self.tree(root);
        let mut tree = lock(&tree);
        let path = path.as_ref();
        match tree.get_mut(path) {
            Ok(node) => match &mut node.data {
                Data::File { bytes: old, .. } => {
                    *old = Arc::new(bytes.to_vec());
                    node.mtime_ns = mtime_ns;
                    Ok(())
                }
                _ => Err(io::ErrorKind::AlreadyExists.into()),
            },
            Err(FsError::NotFound) => {
                tree.create(
                    path,
                    Data::File {
                        bytes: Arc::new(bytes.to_vec()),
                        exec: false,
                    },
                )
                .map_err(into_io)?;
                tree.get_mut(path).map_err(into_io)?.mtime_ns = mtime_ns;
                Ok(())
            }
            Err(error) => Err(into_io(error)),
        }
    }

    pub fn user_set_exec(&self, root: &Path, path: impl AsRef<[u8]>, exec: bool) -> io::Result<()> {
        let tree = self.tree(root);
        let mut tree = lock(&tree);
        match &mut tree.get_mut(path.as_ref()).map_err(into_io)?.data {
            Data::File { exec: bit, .. } => {
                *bit = exec;
                Ok(())
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    pub fn user_symlink(
        &self,
        root: &Path,
        path: impl AsRef<[u8]>,
        target: &str,
    ) -> io::Result<()> {
        let tree = self.tree(root);
        let result = lock(&tree).create(path.as_ref(), Data::Symlink(target.as_bytes().to_vec()));
        result.map_err(into_io)
    }

    /// Removes an entry and everything below it.
    pub fn user_remove(&self, root: &Path, path: impl AsRef<[u8]>) -> io::Result<()> {
        let tree = self.tree(root);
        let mut tree = lock(&tree);
        tree.get(path.as_ref()).map_err(into_io)?;
        tree.take_subtree(path.as_ref());
        Ok(())
    }

    /// The content of a file, if there is one at `path`.
    pub fn user_read(&self, root: &Path, path: impl AsRef<[u8]>) -> Option<Vec<u8>> {
        let tree = self.tree(root);
        let tree = lock(&tree);
        match &tree.get(path.as_ref()).ok()?.data {
            Data::File { bytes, .. } => Some(bytes.to_vec()),
            _ => None,
        }
    }

    /// Every directory a step synced in this folder, oldest first.
    pub fn synced_dirs(&self, root: &Path) -> Vec<Vec<u8>> {
        lock(&self.tree(root)).synced.clone()
    }
}

impl Storage for MemFs {
    fn open_folder(
        &self,
        root: &Path,
        settings: FolderSettings,
    ) -> Result<FolderHandle, StorageError> {
        let backend = MemBackend {
            tree: self.tree(root),
            missing: self.missing,
        };
        FolderHandle::open(root, Arc::new(backend), settings)
    }
}

fn into_io(error: FsError) -> io::Error {
    match error {
        FsError::NotFound => io::ErrorKind::NotFound.into(),
        FsError::Exists => io::ErrorKind::AlreadyExists.into(),
        FsError::Io(error) => error,
        other => io::Error::other(format!("{other:?}")),
    }
}

struct MemBackend {
    tree: Arc<Mutex<Tree>>,
    missing: Missing,
}

impl MemBackend {
    fn tree(&self) -> MutexGuard<'_, Tree> {
        lock(&self.tree)
    }
}

impl Backend for MemBackend {
    fn lstat(&self, path: &[u8]) -> Result<Option<Meta>, FsError> {
        match self.tree().get(path) {
            Ok(node) => Ok(Some(node.meta())),
            Err(FsError::NotFound | FsError::NotDir) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn list(&self, dir: &[u8]) -> Result<Vec<(Vec<u8>, Meta)>, FsError> {
        let tree = self.tree();
        if !matches!(tree.get(dir)?.data, Data::Dir) {
            return Err(FsError::NotDir);
        }
        let skip = if dir.is_empty() { 0 } else { dir.len() + 1 };
        Ok(tree
            .nodes
            .iter()
            .filter(|(key, _)| is_below(key, dir) && !key[skip..].contains(&b'/'))
            .map(|(key, node)| (key[skip..].to_vec(), node.meta()))
            .collect())
    }

    fn read_link(&self, path: &[u8]) -> Result<Vec<u8>, FsError> {
        match &self.tree().get(path)?.data {
            Data::Symlink(target) => Ok(target.clone()),
            _ => Err(FsError::Io(io::ErrorKind::InvalidInput.into())),
        }
    }

    fn open_read(&self, path: &[u8]) -> Result<Box<dyn FileRead>, FsError> {
        let tree = self.tree();
        let node = tree.get(path)?;
        match &node.data {
            Data::File { bytes, .. } => Ok(Box::new(MemReader {
                bytes: bytes.clone(),
                meta: node.meta(),
            })),
            Data::Symlink(_) => Err(FsError::SymlinkInPath),
            Data::Dir => Err(FsError::Io(io::ErrorKind::IsADirectory.into())),
        }
    }

    fn create_new(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError> {
        if self.missing.special_chars && path.contains(&b'?') {
            return Err(FsError::Io(io::ErrorKind::PermissionDenied.into()));
        }
        let data = Data::File {
            bytes: Arc::new(Vec::new()),
            exec: false,
        };
        self.tree().create(path, data)?;
        self.open_write(path)
    }

    fn open_write(&self, path: &[u8]) -> Result<Box<dyn FileWrite>, FsError> {
        let ino = match self.tree().get(path)? {
            Node {
                data: Data::File { .. },
                ino,
                ..
            } => *ino,
            _ => return Err(FsError::Io(io::ErrorKind::InvalidInput.into())),
        };
        Ok(Box::new(MemWriter {
            tree: self.tree.clone(),
            path: path.to_vec(),
            ino,
        }))
    }

    fn mkdir(&self, path: &[u8]) -> Result<(), FsError> {
        self.tree().create(path, Data::Dir)
    }

    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), FsError> {
        if self.missing.symlinks {
            return Err(FsError::Io(io::ErrorKind::PermissionDenied.into()));
        }
        self.tree().create(path, Data::Symlink(target.to_vec()))
    }

    fn rename(&self, from: &[u8], to: &[u8], how: Rename) -> Result<(), FsError> {
        self.tree().rename(from, to, how, !self.missing.exchange)
    }

    fn may_exchange(&self) -> bool {
        !self.missing.exchange
    }

    fn remove(&self, path: &[u8]) -> Result<(), FsError> {
        let mut tree = self.tree();
        let node = tree.get(path)?;
        if matches!(node.data, Data::Dir) && tree.has_children(path) {
            return Err(FsError::NotEmpty);
        }
        tree.nodes.remove(path);
        tree.touch_parent(path, now_ns());
        Ok(())
    }

    fn set_mtime(&self, path: &[u8], mtime_ns: i64) -> Result<(), FsError> {
        let mut tree = self.tree();
        let node = tree.get_mut(path)?;
        if matches!(node.data, Data::Symlink(_)) {
            return Err(FsError::SymlinkInPath);
        }
        node.mtime_ns = mtime_ns;
        Ok(())
    }

    fn set_exec(&self, path: &[u8], exec: bool) -> Result<(), FsError> {
        match &mut self.tree().get_mut(path)?.data {
            Data::File { exec: bit, .. } => {
                if !self.missing.exec_bit {
                    *bit = exec;
                }
                Ok(())
            }
            _ => Err(FsError::Io(io::ErrorKind::InvalidInput.into())),
        }
    }

    fn sync_dir(&self, dir: &[u8]) -> Result<(), FsError> {
        let mut tree = self.tree();
        tree.get(dir)?;
        tree.synced.push(dir.to_vec());
        Ok(())
    }

    fn copy_file(&self, from: &[u8], to: &[u8]) -> Result<u64, CopyError> {
        let mut tree = self.tree();
        let bytes = match &tree.get(from).map_err(CopyError::Open)?.data {
            Data::File { bytes, .. } => bytes.clone(),
            Data::Symlink(_) => return Err(CopyError::Open(FsError::SymlinkInPath)),
            Data::Dir => {
                return Err(CopyError::Open(FsError::Io(
                    io::ErrorKind::IsADirectory.into(),
                )));
            }
        };
        let size = bytes.len() as u64;
        let data = Data::File { bytes, exec: false };
        tree.create(to, data).map_err(CopyError::Create)?;
        Ok(size)
    }
}

/// A snapshot of the file when it was opened.
struct MemReader {
    bytes: Arc<Vec<u8>>,
    meta: Meta,
}

impl FileRead for MemReader {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.bytes.len());
        let len = buf.len().min(self.bytes.len() - start);
        buf[..len].copy_from_slice(&self.bytes[start..start + len]);
        Ok(len)
    }

    fn meta(&self) -> io::Result<Meta> {
        Ok(self.meta)
    }
}

/// Writes to the file it opened, found by path and inode.
struct MemWriter {
    tree: Arc<Mutex<Tree>>,
    path: Vec<u8>,
    ino: u64,
}

impl MemWriter {
    fn with_file<T>(&self, change: impl FnOnce(&mut Node) -> T) -> io::Result<T> {
        let mut tree = lock(&self.tree);
        match tree.get_mut(&self.path) {
            Ok(node) if node.ino == self.ino => Ok(change(node)),
            _ => Err(io::Error::other("the open file was moved or removed")),
        }
    }
}

impl FileWrite for MemWriter {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let offset = usize::try_from(offset).map_err(io::Error::other)?;
        self.with_file(|node| {
            if let Data::File { bytes, .. } = &mut node.data {
                let bytes = Arc::make_mut(bytes);
                if bytes.len() < offset + data.len() {
                    bytes.resize(offset + data.len(), 0);
                }
                bytes[offset..offset + data.len()].copy_from_slice(data);
            }
            node.mtime_ns = now_ns();
        })
    }

    fn len(&self) -> io::Result<u64> {
        let tree = lock(&self.tree);
        match tree.get(&self.path) {
            Ok(node) if node.ino == self.ino => Ok(node.meta().size),
            _ => Err(io::Error::other("the open file was moved or removed")),
        }
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}
