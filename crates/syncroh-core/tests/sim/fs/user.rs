// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a device's user does to the fake folder directly: write, link, rename, delete and
//! chmod.

use super::{FakeFs, Node, UserMove, parent};
use crate::planner_support::*;

impl FakeFs {
    /// A user writes `content` at `path`; returns the NFC path actually written, which on a
    /// case-insensitive filesystem may be an existing spelling.
    pub fn user_write(
        &mut self,
        path: &str,
        content: [u8; 32],
        size: u64,
        now_ns: i64,
    ) -> Option<NfcPath> {
        if self.windows_invalid(path) || !self.make_parents(path, now_ns) {
            return None;
        }
        match self.get(path) {
            Some((_, Node::Dir { .. })) => return None,
            Some((_, Node::File { content: old, .. })) => self.user_lost.push(*old),
            // Saved over the link, as an editor that renames its new file into place does.
            Some((_, Node::Symlink(_))) | None => {}
        }
        let exec = matches!(self.get(path), Some((_, Node::File { exec: true, .. })));
        let node = Node::File {
            content,
            size,
            mtime_ns: self.mtime(now_ns),
            exec,
        };
        self.insert(path, node, now_ns);
        self.actual_path(path)
    }

    /// A user links `path` to `target`, replacing a file there (`ln -sf`); returns the NFC path
    /// written, or `None` where that cannot happen.
    pub fn user_symlink(&mut self, path: &str, target: &str, now_ns: i64) -> Option<NfcPath> {
        if self.mode.no_symlinks || self.windows_invalid(path) || !self.make_parents(path, now_ns) {
            return None;
        }
        match self.get(path) {
            Some((_, Node::Dir { .. })) => return None,
            Some((_, Node::File { content: old, .. })) => self.user_lost.push(*old),
            Some((_, Node::Symlink(_))) | None => {}
        }
        self.insert(path, Node::Symlink(target.to_owned()), now_ns);
        self.actual_path(path)
    }

    /// A user moves the file at `from` to the free name `to`, as a scanner sees it: `from` is
    /// gone and `to` is new, with the same content, and nothing is destroyed. Returns the NFC
    /// paths gone and written, or `None` (changing nothing) when the move cannot happen.
    /// `published_before` is the length of `Sim::published` at the move.
    pub fn user_rename(
        &mut self,
        from: &str,
        to: &str,
        now_ns: i64,
        published_before: usize,
    ) -> Option<(NfcPath, NfcPath)> {
        let Some(Node::File { .. }) = self.file(from) else {
            return None;
        };
        if self.get(to).is_some() || self.windows_invalid(to) || !self.parents_writable(to) {
            return None;
        }
        let gone = self.actual_path(from)?;
        let (_, node) = self.remove(from, now_ns)?;
        if !self.make_parents(to, now_ns) {
            self.insert(from, node, now_ns);
            return None;
        }
        let moved = match &node {
            Node::File { content, .. } => Some(*content),
            _ => None,
        };
        self.insert(to, node, now_ns);
        let written = self.actual_path(to)?;
        if let Some(content) = moved {
            self.user_moved.push(UserMove {
                from: gone.clone(),
                to: written.clone(),
                content,
                published_before,
            });
        }
        Some((gone, written))
    }

    /// Every existing parent of `path` is a directory.
    fn parents_writable(&self, path: &str) -> bool {
        let mut parent_path = parent(path);
        while let Some(dir) = parent_path {
            if let Some((_, node)) = self.get(dir)
                && !matches!(node, Node::Dir { .. })
            {
                return false;
            }
            parent_path = parent(dir);
        }
        true
    }

    /// Removes `path` and everything below it.
    pub fn user_delete(&mut self, path: &str, now_ns: i64) -> Option<NfcPath> {
        let actual = self.actual_path(path)?;
        let prefix = format!("{}/", self.key(path));
        let below: Vec<String> = self
            .entries
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in below {
            if let Some((_, Node::File { content, .. })) = self.entries.remove(&key) {
                self.user_lost.push(content);
            }
        }
        if let Some((_, Node::File { content, .. })) = self.remove(path, now_ns) {
            self.user_lost.push(content);
        }
        Some(actual)
    }

    pub fn user_chmod(&mut self, path: &str) -> Option<NfcPath> {
        let actual = self.actual_path(path)?;
        if self.mode.no_exec_bit {
            return None;
        }
        match self.entries.get_mut(&self.key(path)) {
            Some((_, Node::File { exec, .. })) => {
                *exec = !*exec;
                Some(actual)
            }
            _ => None,
        }
    }
}
