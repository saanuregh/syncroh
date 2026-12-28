// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//! One in-memory folder's entries, and what its filesystem can and cannot do.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::backend::{FsError, Rename};
use super::super::{EntryKind, Meta, names};

const DEV: u64 = 1;

#[derive(Clone, Debug)]
pub(super) enum Data {
    File { bytes: Arc<Vec<u8>>, exec: bool },
    Dir,
    Symlink(Vec<u8>),
}

#[derive(Clone, Debug)]
pub(super) struct Node {
    pub(super) data: Data,
    pub(super) mtime_ns: i64,
    pub(super) ino: u64,
    ctime_ns: i64,
}

impl Node {
    pub(super) fn meta(&self) -> Meta {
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
pub(super) struct Tree {
    pub(super) nodes: BTreeMap<Vec<u8>, Node>,
    next_ino: u64,
    /// The last ctime handed out; ctimes are unique and increasing.
    clock: i64,
    /// Every directory synced, in order.
    pub(super) synced: Vec<Vec<u8>>,
    /// Renames that will fail once: the end of the target path, and the error.
    pub(super) failing_renames: Vec<(Vec<u8>, io::ErrorKind)>,
}

pub(super) fn now_ns() -> i64 {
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
    Some(names::parent_of(path))
}

pub(super) fn is_below(path: &[u8], dir: &[u8]) -> bool {
    dir.is_empty() && !path.is_empty()
        || path.len() > dir.len() && path.starts_with(dir) && path[dir.len()] == b'/'
}

impl Tree {
    pub(super) fn new() -> Tree {
        let mut tree = Tree {
            nodes: BTreeMap::new(),
            next_ino: 1,
            clock: 0,
            synced: Vec::new(),
            failing_renames: Vec::new(),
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

    pub(super) fn get(&self, path: &[u8]) -> Result<&Node, FsError> {
        self.check_parents(path)?;
        self.nodes.get(path).ok_or(FsError::NotFound)
    }

    pub(super) fn get_mut(&mut self, path: &[u8]) -> Result<&mut Node, FsError> {
        self.check_parents(path)?;
        let ctime_ns = self.tick();
        let node = self.nodes.get_mut(path).ok_or(FsError::NotFound)?;
        node.ctime_ns = ctime_ns;
        Ok(node)
    }

    pub(super) fn create(&mut self, path: &[u8], data: Data) -> Result<(), FsError> {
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

    pub(super) fn touch_parent(&mut self, path: &[u8], now: i64) {
        if let Some(dir) = parent(path) {
            let ctime_ns = self.tick();
            if let Some(node) = self.nodes.get_mut(dir) {
                node.mtime_ns = now;
                node.ctime_ns = ctime_ns;
            }
        }
    }

    pub(super) fn has_children(&self, dir: &[u8]) -> bool {
        self.nodes.keys().any(|key| is_below(key, dir))
    }

    /// Takes `from` and everything below it out of the tree, keyed relative to `from`.
    pub(super) fn take_subtree(&mut self, from: &[u8]) -> Vec<(Vec<u8>, Node)> {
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

    pub(super) fn rename(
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
        let failing = |(end, _): &(Vec<u8>, io::ErrorKind)| to.ends_with(end);
        if let Some(index) = self.failing_renames.iter().position(failing) {
            return Err(match self.failing_renames.remove(index).1 {
                io::ErrorKind::AlreadyExists => FsError::Exists,
                error => FsError::Io(error.into()),
            });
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
