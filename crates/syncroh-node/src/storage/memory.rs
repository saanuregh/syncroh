// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders kept in memory, for tests. Each root is its own tree; the `user_*` methods change a
//! folder the way a user would, behind storage's back. Exchange can be switched off to run the
//! fallback sequence.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use super::backend::{Backend, CopyError, FileRead, FileWrite, FsError, Rename};
use super::{EntryKind, FolderHandle, FolderSettings, Meta, Storage, StorageError};
use crate::sync_util::lock;

const DEV: u64 = 1;

#[derive(Clone, Debug)]
enum Data {
    File { bytes: Arc<Vec<u8>>, exec: bool },
    Dir,
    Symlink(Vec<u8>),
}

#[derive(Clone, Debug)]
struct Node {
    data: Data,
    mtime_ns: i64,
    ino: u64,
    ctime_ns: i64,
}

impl Node {
    fn meta(&self) -> Meta {
        let (kind, size, exec) = match &self.data {
            Data::File { bytes, exec } => (EntryKind::File, bytes.len() as u64, *exec),
            Data::Dir => (EntryKind::Dir, 0, false),
            Data::Symlink(target) => (EntryKind::Symlink, target.len() as u64, false),
        };
        Meta {
            kind,
            size,
            mtime_ns: self.mtime_ns,
            exec,
            dev: DEV,
            ino: self.ino,
            ctime_ns: self.ctime_ns,
        }
    }
}

/// One folder's entries by raw path; the root is the empty path.
#[derive(Debug)]
struct Tree {
    nodes: BTreeMap<Vec<u8>, Node>,
    next_ino: u64,
    /// The last ctime handed out; ctimes are unique and increasing.
    clock: i64,
    /// Every directory synced, in order.
    synced: Vec<Vec<u8>>,
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_nanos()).unwrap_or(i64::MAX)
        })
}

fn parent(path: &[u8]) -> Option<&[u8]> {
    if path.is_empty() {
        return None;
    }
    Some(super::names::parent_of(path))
}

fn is_below(path: &[u8], dir: &[u8]) -> bool {
    dir.is_empty() && !path.is_empty()
        || path.len() > dir.len() && path.starts_with(dir) && path[dir.len()] == b'/'
}

impl Tree {
    fn new() -> Tree {
        let mut tree = Tree {
            nodes: BTreeMap::new(),
            next_ino: 1,
            clock: 0,
            synced: Vec::new(),
        };
        tree.insert(Vec::new(), Data::Dir, now_ns());
        tree
    }

    /// The wall clock in nanoseconds, but always later than the previous change.
    fn tick(&mut self) -> i64 {
        self.clock = now_ns().max(self.clock + 1);
        self.clock
    }

    fn insert(&mut self, path: Vec<u8>, data: Data, mtime_ns: i64) {
        let ino = self.next_ino;
        self.next_ino += 1;
        let ctime_ns = self.tick();
        self.nodes.insert(
            path,
            Node {
                data,
                mtime_ns,
                ino,
                ctime_ns,
            },
        );
    }

    /// Every proper prefix must be a directory.
    fn check_parents(&self, path: &[u8]) -> Result<(), FsError> {
        let mut end = 0;
        while let Some(offset) = path[end..].iter().position(|&b| b == b'/') {
            let prefix = &path[..end + offset];
            match self.nodes.get(prefix).map(|node| &node.data) {
                Some(Data::Dir) => {}
                Some(Data::Symlink(_)) => return Err(FsError::SymlinkInPath),
                Some(Data::File { .. }) => return Err(FsError::NotDir),
                None => return Err(FsError::NotFound),
            }
            end += offset + 1;
        }
        Ok(())
    }

    fn get(&self, path: &[u8]) -> Result<&Node, FsError> {
        self.check_parents(path)?;
        self.nodes.get(path).ok_or(FsError::NotFound)
    }

    fn get_mut(&mut self, path: &[u8]) -> Result<&mut Node, FsError> {
        self.check_parents(path)?;
        let ctime_ns = self.tick();
        let node = self.nodes.get_mut(path).ok_or(FsError::NotFound)?;
        node.ctime_ns = ctime_ns;
        Ok(node)
    }

    fn create(&mut self, path: &[u8], data: Data) -> Result<(), FsError> {
        self.check_parents(path)?;
        if let Some(dir) = parent(path)
            && !matches!(self.nodes.get(dir).map(|node| &node.data), Some(Data::Dir))
        {
            return Err(FsError::NotFound);
        }
        if self.nodes.contains_key(path) {
            return Err(FsError::Exists);
        }
        let now = now_ns();
        self.insert(path.to_vec(), data, now);
        self.touch_parent(path, now);
        Ok(())
    }

    fn touch_parent(&mut self, path: &[u8], now: i64) {
        if let Some(dir) = parent(path) {
            let ctime_ns = self.tick();
            if let Some(node) = self.nodes.get_mut(dir) {
                node.mtime_ns = now;
                node.ctime_ns = ctime_ns;
            }
        }
    }

    fn has_children(&self, dir: &[u8]) -> bool {
        self.nodes.keys().any(|key| is_below(key, dir))
    }

    /// Takes `from` and everything below it out of the tree, keyed relative to `from`.
    fn take_subtree(&mut self, from: &[u8]) -> Vec<(Vec<u8>, Node)> {
        let keys: Vec<Vec<u8>> = self
            .nodes
            .keys()
            .filter(|key| key.as_slice() == from || is_below(key, from))
            .cloned()
            .collect();
        keys.into_iter()
            .filter_map(|key| {
                let node = self.nodes.remove(&key)?;
                Some((key[from.len()..].to_vec(), node))
            })
            .collect()
    }

    fn put_subtree(&mut self, to: &[u8], entries: Vec<(Vec<u8>, Node)>) {
        let ctime_ns = self.tick();
        for (suffix, mut node) in entries {
            let mut key = to.to_vec();
            key.extend_from_slice(&suffix);
            if suffix.is_empty() {
                node.ctime_ns = ctime_ns;
            }
            self.nodes.insert(key, node);
        }
    }

    fn rename(
        &mut self,
        from: &[u8],
        to: &[u8],
        how: Rename,
        exchange: bool,
    ) -> Result<(), FsError> {
        self.get(from)?;
        self.check_parents(to)?;
        if from == to || is_below(to, from) || is_below(from, to) {
            return Err(FsError::Io(io::ErrorKind::InvalidInput.into()));
        }
        let target = self.nodes.get(to).map(|node| node.data.clone());
        match how {
            Rename::NoReplace if target.is_some() => return Err(FsError::Exists),
            Rename::Exchange if !exchange => return Err(FsError::Unsupported),
            Rename::Exchange if target.is_none() => return Err(FsError::NotFound),
            Rename::Replace if matches!(target, Some(Data::Dir)) && self.has_children(to) => {
                return Err(FsError::NotEmpty);
            }
            _ => {}
        }
        if let Some(dir) = parent(to)
            && !matches!(self.nodes.get(dir).map(|node| &node.data), Some(Data::Dir))
        {
            return Err(FsError::NotFound);
        }
        let moving = self.take_subtree(from);
        let displaced = self.take_subtree(to);
        self.put_subtree(to, moving);
        if how == Rename::Exchange {
            self.put_subtree(from, displaced);
        }
        let now = now_ns();
        self.touch_parent(from, now);
        self.touch_parent(to, now);
        Ok(())
    }
}

/// In-memory folders keyed by root path. Clones share the folders.
#[derive(Clone, Debug, Default)]
pub struct MemFs {
    trees: Arc<Mutex<BTreeMap<PathBuf, Arc<Mutex<Tree>>>>>,
    no_exchange: bool,
}

impl MemFs {
    pub fn new() -> MemFs {
        MemFs::default()
    }

    /// The same folders, but renames cannot exchange, so replaces use the fallback sequence.
    pub fn without_exchange(&self) -> MemFs {
        MemFs {
            trees: self.trees.clone(),
            no_exchange: true,
        }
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
            exchange: !self.no_exchange,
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
    exchange: bool,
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
        self.tree().create(path, Data::Symlink(target.to_vec()))
    }

    fn rename(&self, from: &[u8], to: &[u8], how: Rename) -> Result<(), FsError> {
        self.tree().rename(from, to, how, self.exchange)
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
                *bit = exec;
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
