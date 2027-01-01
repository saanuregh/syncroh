// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! An in-memory folder that executes the planner's disk commands the way storage must:
//! refusing a step whose `expected` state differs, treating `DiskState::Dir` as an empty
//! directory (except one kept as a conflict copy, which moves aside whole), never overwriting
//! a conflict copy name, refusing to create an entry under a parent spelled differently than
//! planned, and never destroying content except on a user's own action.

use std::collections::{BTreeMap, BTreeSet};

use unicode_normalization::UnicodeNormalization;

use crate::planner_support::*;
use syncroh_core::planner::{MetadataPlan, ReplacePlan, TrashPlan};

mod user;

/// How a device's filesystem treats names and times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsMode {
    pub case_insensitive: bool,
    /// Stores names decomposed, as macOS does; lookups ignore the normalization form.
    pub nfd: bool,
    /// Mtimes in 2 s steps, as on FAT.
    pub coarse_mtime: bool,
    /// Refuses names Windows cannot hold.
    pub windows_names: bool,
    /// Stores no exec bits, as FAT; a scan reports some files as executable anyway.
    pub no_exec_bit: bool,
    /// Cannot create symlinks, as FAT.
    pub no_symlinks: bool,
    /// Reports directory mtimes, which change whenever a child is added or removed. Off, the
    /// scanner reports 0 for every directory.
    pub dir_mtimes: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    File {
        content: [u8; 32],
        size: u64,
        mtime_ns: i64,
        exec: bool,
    },
    Dir {
        mtime_ns: i64,
    },
    Symlink(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeFs {
    pub mode: FsMode,
    /// Lookup key (NFC, case folded when insensitive) to the stored spelling and entry.
    entries: BTreeMap<String, (String, Node)>,
    /// Content moved aside by the planner's steps.
    pub trash: Vec<(String, Node)>,
    /// Content fetched into `.syncroh/tmp`.
    pub tmp: BTreeSet<[u8; 32]>,
    /// Content a user overwrote or deleted directly, once per copy destroyed.
    pub user_lost: Vec<[u8; 32]>,
    /// Files a user renamed.
    pub user_moved: Vec<UserMove>,
    /// Every content this folder ever held.
    pub ever_held: BTreeSet<[u8; 32]>,
    /// Steps the planner should never have issued, such as a replace before its blocks.
    pub anomalies: Vec<String>,
    /// Lookup keys of directories a scan cannot list, as after a permission change.
    unreadable: BTreeSet<String>,
}

/// A file a user renamed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserMove {
    pub from: NfcPath,
    pub to: NfcPath,
    pub content: [u8; 32],
    /// How many records were published (`Sim::published`) when it moved: only those can be
    /// the version that moved.
    pub published_before: usize,
}

const TWO_SECONDS: i64 = 2 * SECOND;

fn nfc(text: &str) -> String {
    text.nfc().collect()
}

fn parent(path: &str) -> Option<&str> {
    path.rfind('/').map(|slash| &path[..slash])
}

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl FakeFs {
    pub fn new(mode: FsMode) -> FakeFs {
        FakeFs {
            mode,
            entries: BTreeMap::new(),
            trash: Vec::new(),
            tmp: BTreeSet::new(),
            user_lost: Vec::new(),
            user_moved: Vec::new(),
            ever_held: BTreeSet::new(),
            anomalies: Vec::new(),
            unreadable: BTreeSet::new(),
        }
    }

    /// Makes the directory at `path` unlistable for scans, or listable again.
    pub fn set_unreadable(&mut self, path: &str, unreadable: bool) {
        let key = self.key(path);
        if unreadable {
            self.unreadable.insert(key);
        } else {
            self.unreadable.remove(&key);
        }
    }

    /// Flips whether the directory at `path` is listable.
    pub fn toggle_unreadable(&mut self, path: &str) {
        let key = self.key(path);
        if !self.unreadable.remove(&key) {
            self.unreadable.insert(key);
        }
    }

    pub fn all_readable(&mut self) {
        self.unreadable.clear();
    }

    fn below_unreadable(&self, key: &str) -> bool {
        self.unreadable
            .iter()
            .any(|dir| key.starts_with(&format!("{dir}/")))
    }

    /// The unreadable directories a scan of `scope` runs into, which it reports as unknown.
    pub fn unknown(&self, scope: &ScanScope) -> Vec<NfcPath> {
        let reaches = |dir: &str| match scope {
            ScanScope::Full => true,
            ScanScope::Paths(roots) => roots.iter().any(|root| {
                let root = self.key(root.as_str());
                root == dir
                    || root.starts_with(&format!("{dir}/"))
                    || dir.starts_with(&format!("{root}/"))
            }),
        };
        self.unreadable
            .iter()
            .filter(|dir| reaches(dir))
            .filter_map(|dir| self.entries.get(dir))
            .map(|(spelling, _)| NfcPath::normalize(spelling).unwrap())
            .collect()
    }

    pub fn target(&self) -> Target {
        Target {
            case_insensitive: self.mode.case_insensitive,
            windows_names: self.mode.windows_names,
            no_special_chars: false,
            no_exec_bit: self.mode.no_exec_bit,
            no_symlinks: self.mode.no_symlinks,
        }
    }

    /// Whether two names are one entry on this filesystem.
    pub fn same_name(&self, a: &str, b: &str) -> bool {
        self.key(a) == self.key(b)
    }

    fn key(&self, name: &str) -> String {
        let normalized = nfc(name);
        if self.mode.case_insensitive {
            normalized.to_lowercase()
        } else {
            normalized
        }
    }

    pub fn mtime(&self, mtime_ns: i64) -> i64 {
        if self.mode.coarse_mtime {
            mtime_ns - mtime_ns.rem_euclid(TWO_SECONDS)
        } else {
            mtime_ns
        }
    }

    fn get(&self, path: &str) -> Option<&(String, Node)> {
        self.entries.get(&self.key(path))
    }

    fn has_children(&self, path: &str) -> bool {
        let prefix = format!("{}/", self.key(path));
        self.entries
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(key, _)| key.starts_with(&prefix))
    }

    /// The spelling a new entry at `path` gets: its existing parents' spellings, then its own
    /// name in the filesystem's normalization form.
    fn spelling(&self, path: &str) -> String {
        let own = if self.mode.nfd {
            leaf(path).nfd().collect()
        } else {
            leaf(path).to_owned()
        };
        match parent(path) {
            Some(dir) => {
                let dir = self
                    .get(dir)
                    .map_or_else(|| self.spelling(dir), |(spelling, _)| spelling.clone());
                format!("{dir}/{own}")
            }
            None => own,
        }
    }

    fn touch_parent(&mut self, path: &str, now_ns: i64) {
        let mtime = self.mtime(now_ns);
        if let Some(dir) = parent(path)
            && let Some((_, Node::Dir { mtime_ns })) = self.entries.get_mut(&self.key(dir))
        {
            *mtime_ns = mtime;
        }
    }

    fn insert(&mut self, path: &str, node: Node, now_ns: i64) {
        if let Node::File { content, .. } = &node {
            self.ever_held.insert(*content);
        }
        let key = self.key(path);
        let spelling = match self.entries.get(&key) {
            Some((spelling, _)) => spelling.clone(),
            None => self.spelling(path),
        };
        self.entries.insert(key, (spelling, node));
        self.touch_parent(path, now_ns);
    }

    /// A faulty step trashes `path` with no record behind it, for tests of the checks.
    pub fn fault_trash(&mut self, path: &str, now_ns: i64) {
        if let Some(entry) = self.remove(path, now_ns) {
            self.trash.push(entry);
        }
    }

    fn remove(&mut self, path: &str, now_ns: i64) -> Option<(String, Node)> {
        let removed = self.entries.remove(&self.key(path));
        self.touch_parent(path, now_ns);
        removed
    }

    /// Creates missing parent directories; fails when a parent is not a directory.
    fn make_parents(&mut self, path: &str, now_ns: i64) -> bool {
        let Some(dir) = parent(path) else {
            return true;
        };
        match self.get(dir) {
            Some((_, Node::Dir { .. })) => true,
            Some(_) => false,
            None => {
                if !self.make_parents(dir, now_ns) {
                    return false;
                }
                let mtime_ns = self.mtime(now_ns);
                self.insert(dir, Node::Dir { mtime_ns }, now_ns);
                true
            }
        }
    }

    fn windows_invalid(&self, path: &str) -> bool {
        self.mode.windows_names
            && syncroh_core::paths::unrepresentable(
                &[NfcPath::normalize(path).unwrap()],
                Target {
                    case_insensitive: false,
                    windows_names: true,
                    ..Target::default()
                },
            )
            .contains_key(&NfcPath::normalize(path).unwrap())
    }

    /// Whether the entry at `path` is what the planner expects. Content, kind, size and exec
    /// bit (where there is one) must match; mtimes within the folder's 2 s tolerance (decision
    /// 53).
    fn matches(&self, path: &str, expected: &DiskState) -> bool {
        match (self.get(path).map(|(_, node)| node), expected) {
            (None, DiskState::Absent) => true,
            (
                Some(Node::File {
                    content,
                    size,
                    mtime_ns,
                    exec,
                }),
                DiskState::File {
                    content: want,
                    size: want_size,
                    mtime_ns: want_mtime,
                    exec: want_exec,
                },
            ) => {
                Some(*content) == *want
                    && size == want_size
                    && (self.mode.no_exec_bit || exec == want_exec)
                    && mtime_ns.abs_diff(*want_mtime) <= TWO_SECONDS.unsigned_abs()
            }
            (Some(Node::Dir { .. }), DiskState::Dir) => !self.has_children(path),
            (Some(Node::Symlink(target)), DiskState::Symlink { target: want }) => target == want,
            _ => false,
        }
    }

    pub fn replace(&mut self, plan: &ReplacePlan, now_ns: i64) -> bool {
        let record = &plan.record;
        let path = record.path.as_str();
        let copy = match &plan.old {
            OldFile::ConflictCopy(copy) => Some(copy.as_str()),
            OldFile::Trash => None,
        };
        let moves_tree = copy.is_some()
            && plan.expected == DiskState::Dir
            && matches!(self.file(path), Some(Node::Dir { .. }));
        if !moves_tree && !self.matches(path, &plan.expected) {
            return false;
        }
        if copy.is_some_and(|copy| self.get(copy).is_some()) || !self.lands_as_named(path) {
            return false;
        }
        let node = match record.kind {
            Kind::File => {
                let Some(content) = record.content.filter(|hash| self.tmp.contains(hash)) else {
                    self.anomalies
                        .push(format!("replace of {path} before its blocks arrived"));
                    return false;
                };
                Node::File {
                    content,
                    size: record.size,
                    mtime_ns: self.mtime(record.mtime_ns),
                    exec: record.exec && !self.mode.no_exec_bit,
                }
            }
            Kind::Dir => Node::Dir {
                mtime_ns: self.mtime(record.mtime_ns),
            },
            Kind::Symlink if self.mode.no_symlinks => {
                self.anomalies
                    .push(format!("symlink at {path}, where none can exist"));
                return false;
            }
            Kind::Symlink => Node::Symlink(record.symlink_target.clone().unwrap_or_default()),
        };
        if !self.make_parents(path, now_ns) {
            return false;
        }
        if moves_tree && let Some(copy) = copy {
            self.move_below(path, copy);
        }
        if let Some((spelling, old)) = self.remove(path, now_ns) {
            match copy {
                Some(copy) => self.insert(copy, old, now_ns),
                None => self.trash.push((spelling, old)),
            }
        }
        self.insert(path, node, now_ns);
        true
    }

    /// Whether an entry created at `path` gets that name: an existing parent spelled another
    /// way on a case-insensitive filesystem would put it under a different one.
    fn lands_as_named(&self, path: &str) -> bool {
        nfc(&self.spelling(path)) == nfc(path)
    }

    /// Moves every entry below directory `from` to the same place below `to`.
    fn move_below(&mut self, from: &str, to: &str) {
        let prefix = format!("{}/", self.key(from));
        let below: Vec<String> = self
            .entries
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        let target = self.spelling(to);
        let depth = from.split('/').count();
        for key in below {
            if let Some((spelling, node)) = self.entries.remove(&key) {
                let cut = spelling
                    .match_indices('/')
                    .nth(depth - 1)
                    .map_or(spelling.len(), |(slash, _)| slash);
                let moved = format!("{target}{}", &spelling[cut..]);
                self.entries.insert(self.key(&moved), (moved, node));
            }
        }
    }

    /// Removes the entry to the trash, or to its conflict copy name, which is never
    /// overwritten.
    pub fn move_to_trash(&mut self, plan: &TrashPlan, now_ns: i64) -> bool {
        let path = plan.path.as_str();
        if !self.matches(path, &plan.expected) {
            return false;
        }
        let copy = match &plan.old {
            OldFile::ConflictCopy(copy) => Some(copy.as_str()),
            OldFile::Trash => None,
        };
        if let Some(copy) = copy
            && (self.get(copy).is_some() || !self.lands_as_named(copy))
        {
            return false;
        }
        if let Some((spelling, old)) = self.remove(path, now_ns) {
            match copy {
                Some(copy) => {
                    if !self.make_parents(copy, now_ns) {
                        self.insert(path, old, now_ns);
                        return false;
                    }
                    self.insert(copy, old, now_ns);
                }
                None => self.trash.push((spelling, old)),
            }
        }
        true
    }

    pub fn set_metadata(&mut self, plan: &MetadataPlan) -> bool {
        let path = plan.path.as_str();
        if !self.matches(path, &plan.expected) {
            return false;
        }
        let mtime = self.mtime(plan.mtime_ns);
        let stored_exec = plan.exec && !self.mode.no_exec_bit;
        match self.entries.get_mut(&self.key(path)) {
            Some((_, Node::File { mtime_ns, exec, .. })) => {
                *mtime_ns = mtime;
                *exec = stored_exec;
                true
            }
            _ => {
                self.anomalies
                    .push(format!("metadata step for {path}, which is not a file"));
                false
            }
        }
    }

    fn in_scope(&self, key: &str, scope: &ScanScope) -> bool {
        match scope {
            ScanScope::Full => true,
            ScanScope::Paths(roots) => roots.iter().any(|root| {
                let root = self.key(root.as_str());
                key == root || key.starts_with(&format!("{root}/"))
            }),
        }
    }

    /// Every entry in scope, as a scanner reports it: the NFC key, and the on-disk spelling
    /// when it differs.
    pub fn scan(&self, scope: &ScanScope) -> Vec<ScannedFile> {
        let mut found = Vec::new();
        for (key, (spelling, node)) in &self.entries {
            if !self.in_scope(key, scope) || self.below_unreadable(key) {
                continue;
            }
            let path = NfcPath::normalize(spelling).unwrap();
            let disk_name = (path.as_str() != spelling).then(|| spelling.as_bytes().to_vec());
            let scanned = match node {
                Node::File {
                    content,
                    size,
                    mtime_ns,
                    exec,
                } => ScannedFile {
                    path,
                    disk_name,
                    kind: Kind::File,
                    size: *size,
                    mtime_ns: *mtime_ns,
                    // Where there is no bit, what is reported means nothing.
                    exec: if self.mode.no_exec_bit {
                        size % 2 == 0
                    } else {
                        *exec
                    },
                    symlink_target: None,
                    content: Some(*content),
                },
                Node::Dir { mtime_ns } => ScannedFile {
                    path,
                    disk_name,
                    kind: Kind::Dir,
                    size: 0,
                    mtime_ns: if self.mode.dir_mtimes { *mtime_ns } else { 0 },
                    exec: false,
                    symlink_target: None,
                    content: None,
                },
                Node::Symlink(target) => ScannedFile {
                    path,
                    disk_name,
                    kind: Kind::Symlink,
                    size: 0,
                    mtime_ns: 0,
                    exec: false,
                    symlink_target: Some(target.clone()),
                    content: None,
                },
            };
            found.push(scanned);
        }
        found
    }

    pub fn file(&self, path: &str) -> Option<&Node> {
        self.get(path).map(|(_, node)| node)
    }

    pub fn actual_path(&self, path: &str) -> Option<NfcPath> {
        self.get(path)
            .map(|(spelling, _)| NfcPath::normalize(spelling).unwrap())
    }

    /// Every entry by NFC path.
    pub fn entries(&self) -> impl Iterator<Item = (NfcPath, &Node)> {
        self.entries
            .values()
            .map(|(spelling, node)| (NfcPath::normalize(spelling).unwrap(), node))
    }

    /// Whether any file in the folder holds `content`, so this device can serve it.
    pub fn holds(&self, content: &[u8; 32]) -> bool {
        self.entries
            .values()
            .any(|(_, node)| matches!(node, Node::File { content: c, .. } if c == content))
    }
}
