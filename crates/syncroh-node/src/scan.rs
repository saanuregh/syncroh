// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Scanning a folder into the planner's [`ScanResult`] (decisions 17, 18, 24, 38, 56), and the
//! watcher that says when to scan.
//!
//! A scan lists entries without following symlinks, skips the `.syncroh` directory, ignored
//! paths, special files and anything on another filesystem, checks every name with
//! [`check_local_names`], and hashes each file with BLAKE3 while building its bao outboard. A
//! file whose metadata changed while it was hashed is reported without content: the planner
//! then neither records nor deletes it, and the caller rescans [`ScanReport::unhashed`].

mod hash;
mod ignore_rules;
mod watch;

use std::collections::{BTreeMap, BTreeSet};

use syncroh_core::index::Kind;
use syncroh_core::paths::{InvalidReason, NfcPath, check_local_names};
use syncroh_core::planner::{ScanResult, ScanScope, ScannedFile};

use crate::storage::{EntryKind, FolderHandle, FsError, MARKER, Meta, StorageError, display, join};

pub use hash::{CHUNK_GROUP_LOG, FileVersion, Rebuilt, load_or_rebuild_outboard, load_outboard};
pub use ignore_rules::{IgnoreError, IgnoreRules};
pub use watch::{FolderWatcher, WatchError, WatchSettings};

/// A raw on-disk path and its metadata.
type Entry = (Vec<u8>, Meta);

/// A file's hash from an earlier scan, reused while its inode is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownFile {
    pub size: u64,
    pub mtime_ns: i64,
    pub ino: u64,
    pub ctime_ns: i64,
    pub content: [u8; 32],
}

impl KnownFile {
    fn matches(&self, meta: &Meta) -> bool {
        self.size == meta.size
            && self.mtime_ns == meta.mtime_ns
            && self.ino == meta.ino
            && self.ctime_ns == meta.ctime_ns
    }
}

pub struct ScanOptions<'a> {
    pub ignore: &'a IgnoreRules,
    /// Earlier hashes by path, from [`ScanReport::hashed`].
    pub known: &'a dyn Fn(&NfcPath) -> Option<KnownFile>,
    /// Called while a file is hashed, with the bytes hashed so far.
    pub progress: &'a dyn Fn(&NfcPath, u64),
}

fn nothing_known(_: &NfcPath) -> Option<KnownFile> {
    None
}

fn no_progress(_: &NfcPath, _: u64) {}

impl<'a> ScanOptions<'a> {
    /// No earlier hashes and no progress reports.
    pub fn new(ignore: &'a IgnoreRules) -> ScanOptions<'a> {
        ScanOptions {
            ignore,
            known: &nothing_known,
            progress: &no_progress,
        }
    }
}

/// A name that cannot be synced from this device, for `syncroh status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidName {
    pub disk_name: Vec<u8>,
    pub reason: InvalidReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// Another filesystem is mounted here; nothing below is scanned (decision 56).
    MountBoundary,
    /// A device, socket or pipe.
    SpecialFile,
    Unreadable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub disk_name: Vec<u8>,
    pub reason: SkipReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    pub result: ScanResult,
    /// Files that changed while hashed; they are in `result.found` without content. Rescan
    /// these paths once they settle.
    pub unhashed: Vec<NfcPath>,
    pub invalid: Vec<InvalidName>,
    /// Entries left out, with nothing below them scanned. Files that could not be read are
    /// also in `result.found`, without content.
    pub skipped: Vec<Skipped>,
    /// The hashes to pass as [`ScanOptions::known`] next time.
    pub hashed: Vec<(NfcPath, KnownFile)>,
}

/// Scans `scope`; fails with [`StorageError::MarkerMissing`] when `.syncroh` is gone.
pub fn scan(
    folder: &FolderHandle,
    scope: &ScanScope,
    options: &ScanOptions<'_>,
) -> Result<ScanReport, StorageError> {
    folder.check_marker()?;
    let started_ns = unix_now_ns();
    let mut walk = Walk {
        folder,
        ignore: options.ignore,
        entries: BTreeMap::new(),
        skipped: Vec::new(),
        unseen: Vec::new(),
    };
    match scope {
        ScanScope::Full => walk.list(b"", true)?,
        ScanScope::Paths(paths) => {
            for path in paths {
                match roots(folder, path)? {
                    Some(roots) => {
                        for (raw, meta) in roots {
                            walk.visit(raw, meta);
                        }
                    }
                    None => walk.unseen.push(path.clone()),
                }
            }
        }
    }
    let Walk {
        entries,
        skipped,
        unseen,
        ..
    } = walk;
    let mut report = ScanReport {
        result: ScanResult {
            scope: scope.clone(),
            found: Vec::new(),
            unknown: unseen,
            started: None,
        },
        unhashed: Vec::new(),
        invalid: Vec::new(),
        skipped,
        hashed: Vec::new(),
    };
    let raws: Vec<Vec<u8>> = entries.keys().cloned().collect();
    for (name, meta) in check_local_names(&raws)
        .into_iter()
        .zip(entries.into_values())
    {
        match name.key {
            Ok(path) => describe(folder, options, name.disk_name, path, meta, &mut report)?,
            Err(reason) => report.invalid.push(InvalidName {
                disk_name: name.disk_name,
                reason,
            }),
        }
    }
    report.result.found.sort_by(|a, b| a.path.cmp(&b.path));
    fill_unknown(&mut report);
    if *scope == ScanScope::Full {
        drop_unused_outboards(folder, &report, started_ns)?;
    }
    Ok(report)
}

/// Every skipped or invalid entry the index could hold, so the planner keeps what it has
/// there: mount boundaries, unreadable entries and NFC twins. Special files are not unknown:
/// whatever was synced at that path is gone. Names that are not UTF-8 or not safe have no
/// index entry to keep.
fn fill_unknown(report: &mut ScanReport) {
    let skipped = report
        .skipped
        .iter()
        .filter(|skipped| skipped.reason != SkipReason::SpecialFile)
        .map(|skipped| &skipped.disk_name);
    let invalid = report.invalid.iter().map(|invalid| &invalid.disk_name);
    let unknown = &mut report.result.unknown;
    unknown.extend(skipped.chain(invalid).filter_map(|raw| {
        let text = std::str::from_utf8(raw).ok()?;
        NfcPath::normalize(text).ok()
    }));
    unknown.sort();
    unknown.dedup();
}

/// Outboards written this close before a full scan started still count as written during it,
/// for filesystems with coarse timestamps.
const OUTBOARD_MTIME_SLACK_NS: i64 = 2_000_000_000;

/// After a full scan, removes outboards for content no file in the folder holds. Outboards
/// written since the scan started are kept: a step may have put that content in place after
/// the scan listed the folder (the transfer's own rebuild would cover it, at the cost of a
/// hash). Outboards are derived data: one removed while a file with that content was unhashed
/// or unseen is rebuilt by the next scan that hashes it, or when a peer asks for it.
fn drop_unused_outboards(
    folder: &FolderHandle,
    report: &ScanReport,
    started_ns: i64,
) -> Result<(), StorageError> {
    let present: BTreeSet<[u8; 32]> = report
        .result
        .found
        .iter()
        .filter_map(|file| file.content)
        .collect();
    let fresh_from = started_ns.saturating_sub(OUTBOARD_MTIME_SLACK_NS);
    folder.retain_outboards(|content, mtime_ns| present.contains(content) || mtime_ns >= fresh_from)
}

fn unix_now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_nanos()).unwrap_or(i64::MAX)
        })
}

/// The entries a scope path names: every on-disk spelling of it, so twins are both seen.
/// `None` when the path is on another filesystem, below a name with two spellings, or in a
/// directory that cannot be read.
fn roots(folder: &FolderHandle, path: &NfcPath) -> Result<Option<Vec<Entry>>, StorageError> {
    let (dir, leaf) = match path.as_str().rsplit_once('/') {
        Some((dir, leaf)) => (Some(dir), leaf),
        None => (None, path.as_str()),
    };
    let dir_raw = match dir {
        None => Vec::new(),
        Some(dir) => {
            let Ok(dir) = NfcPath::parse(dir) else {
                return Ok(Some(Vec::new()));
            };
            match crate::storage::lookup_dir(folder, &dir) {
                Ok(Some(raw)) => raw,
                Ok(None) => return Ok(Some(Vec::new())),
                Err(StorageError::Refused { .. }) => return Ok(None),
                Err(error @ StorageError::Io { .. }) => return Ok(unreachable_dir(&error)),
                Err(error) => return Err(error),
            }
        }
    };
    let wanted = |name: &[u8]| {
        std::str::from_utf8(name)
            .ok()
            .and_then(|name| NfcPath::normalize(name).ok())
            .is_some_and(|name| name.as_str() == leaf)
    };
    let entries = match folder.backend().list_matching(&dir_raw, &wanted) {
        Ok(entries) => entries,
        Err(FsError::NotFound | FsError::NotDir | FsError::SymlinkInPath) => {
            return Ok(Some(Vec::new()));
        }
        Err(FsError::CrossesMount) => return Ok(None),
        Err(error) => {
            let error = error.into_storage("list", &display(&dir_raw));
            return Ok(unreachable_dir(&error));
        }
    };
    Ok(Some(
        entries
            .into_iter()
            .map(|(name, meta)| (join(&dir_raw, &name), meta))
            .collect(),
    ))
}

/// One directory this device cannot read must not keep the other paths of a scan from being seen.
fn unreachable_dir(error: &StorageError) -> Option<Vec<Entry>> {
    tracing::debug!(%error, "a changed path cannot be looked at");
    None
}

struct Walk<'a> {
    folder: &'a FolderHandle,
    ignore: &'a IgnoreRules,
    entries: BTreeMap<Vec<u8>, Meta>,
    skipped: Vec<Skipped>,
    /// Scope paths that could not be reached.
    unseen: Vec<NfcPath>,
}

impl Walk<'_> {
    fn skip(&mut self, raw: Vec<u8>, reason: SkipReason) {
        self.skipped.push(Skipped {
            disk_name: raw,
            reason,
        });
    }

    fn visit(&mut self, raw: Vec<u8>, meta: Meta) {
        if raw == MARKER
            || self
                .ignore
                .is_ignored_raw(&raw, meta.kind == EntryKind::Dir)
        {
            return;
        }
        if meta.dev != self.folder.root_dev() && meta.kind != EntryKind::Symlink {
            return self.skip(raw, SkipReason::MountBoundary);
        }
        if meta.kind == EntryKind::Other {
            return self.skip(raw, SkipReason::SpecialFile);
        }
        let is_dir = meta.kind == EntryKind::Dir;
        self.entries.insert(raw.clone(), meta);
        if is_dir {
            // Only the folder root's listing may fail the scan; below it the error is listed.
            let _ = self.list(&raw, false);
        }
    }

    fn list(&mut self, dir: &[u8], is_root: bool) -> Result<(), StorageError> {
        match self.folder.backend().list(dir) {
            Ok(mut children) => {
                children.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, meta) in children {
                    self.visit(join(dir, &name), meta);
                }
                Ok(())
            }
            Err(error) if is_root => Err(error.into_storage("list", &display(dir))),
            Err(FsError::CrossesMount) => {
                self.entries.remove(dir);
                self.skip(dir.to_vec(), SkipReason::MountBoundary);
                Ok(())
            }
            Err(error) => {
                let reason = error.into_storage("list", &display(dir)).to_string();
                self.skip(dir.to_vec(), SkipReason::Unreadable(reason));
                Ok(())
            }
        }
    }
}

fn describe(
    folder: &FolderHandle,
    options: &ScanOptions<'_>,
    raw: Vec<u8>,
    path: NfcPath,
    meta: Meta,
    report: &mut ScanReport,
) -> Result<(), StorageError> {
    let disk_name = (path.as_str().as_bytes() != raw.as_slice()).then(|| raw.clone());
    let mut file = ScannedFile {
        path,
        disk_name,
        kind: Kind::File,
        size: 0,
        mtime_ns: meta.mtime_ns,
        exec: false,
        symlink_target: None,
        content: None,
    };
    match meta.kind {
        EntryKind::Dir => file.kind = Kind::Dir,
        EntryKind::Symlink => {
            // Symlink mtimes are not synced: storage cannot set them everywhere.
            file.kind = Kind::Symlink;
            file.mtime_ns = 0;
            let target = match folder.backend().read_link(&raw) {
                Ok(target) => target,
                Err(error) => {
                    let reason = error.into_storage("read link", &display(&raw)).to_string();
                    report.skipped.push(Skipped {
                        disk_name: raw,
                        reason: SkipReason::Unreadable(reason),
                    });
                    return Ok(());
                }
            };
            match String::from_utf8(target) {
                Ok(target) => file.symlink_target = Some(target),
                Err(_) => {
                    report.invalid.push(InvalidName {
                        disk_name: raw,
                        reason: InvalidReason::NotUtf8,
                    });
                    return Ok(());
                }
            }
        }
        EntryKind::File => {
            file.size = meta.size;
            file.exec = meta.exec;
            let known = (options.known)(&file.path).filter(|known| known.matches(&meta));
            match known {
                Some(known) if folder.has_outboard(&known.content)? => {
                    file.content = Some(known.content);
                    report.hashed.push((file.path.clone(), known));
                }
                _ => match hash::hash_file(folder, &raw, &file.path, options.progress, None) {
                    hash::Outcome::Hashed { content, meta } => {
                        file.size = meta.size;
                        file.mtime_ns = meta.mtime_ns;
                        file.exec = meta.exec;
                        file.content = Some(content);
                        let known = KnownFile {
                            size: meta.size,
                            mtime_ns: meta.mtime_ns,
                            ino: meta.ino,
                            ctime_ns: meta.ctime_ns,
                            content,
                        };
                        report.hashed.push((file.path.clone(), known));
                    }
                    hash::Outcome::Changed => report.unhashed.push(file.path.clone()),
                    hash::Outcome::Failed(error) => report.skipped.push(Skipped {
                        disk_name: raw,
                        reason: SkipReason::Unreadable(error.to_string()),
                    }),
                },
            }
        }
        EntryKind::Other => return Ok(()),
    }
    report.result.found.push(file);
    Ok(())
}
