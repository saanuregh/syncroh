// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folder storage: the only code that reads or writes inside a synced folder (decisions 14–16,
//! 35, 36, 56, 59).
//!
//! [`Storage`] opens a folder; the [`FolderHandle`] it returns runs the planner's disk steps.
//! The steps are written once, in `steps.rs`, over a small set of filesystem primitives that
//! [`LocalFs`] and [`MemFs`] each implement, so both refuse and move things identically.
//!
//! Layout of the metadata directory, `.syncroh/` in the folder root:
//!
//! - `.syncroh/` itself is the folder marker; without it every operation fails with
//!   [`StorageError::MarkerMissing`].
//! - `identity`: the folder id and index store id the marker belongs to (`identity.rs`).
//! - `tmp/part-*`: temp files being written ([`FolderHandle::create_temp`]). Entries in
//!   `tmp` unchanged for a day are removed when the folder opens and daily while it runs
//!   ([`FolderHandle::clean_temp`]).
//! - `tmp/content-<blake3 hex>`: verified content ready for a replace
//!   ([`FolderHandle::finish_temp`]). Each replace copies it to a private `stage-*` file, so
//!   one fetch serves every path with that content; the node removes it once no step wants
//!   it ([`FolderHandle::discard_content`]).
//! - `tmp/stage-*`, `tmp/ob-*`: a directory or symlink about to be put in place, an outboard
//!   being written.
//! - `tmp/case-probe`, `tmp/exec-probe-*`, `tmp/link-probe-*`, `tmp/chars-probe-*`: probe at
//!   open whether the filesystem folds case, stores exec bits, holds symlinks and allows every
//!   character in names (`probe.rs`). All but the first are removed at once.
//! - `trash/<id>/meta` and `trash/<id>/data`: a replaced or deleted entry and what is known
//!   about it (`trash.rs` has the format). The metadata is written before the entry moves, so
//!   a crash never leaves the old entry anywhere but at its path or in the trash.
//! - `outboard/<blake3 hex>`: the file's bao outboard (see [`crate::scan`]); a full scan
//!   removes those of content no file holds any more.
//!
//! Every step compares the disk with the planner's `expected` state first, and once more after
//! the old entry has moved aside, then puts it back if it differs ([`StorageError::ConcurrentChange`]).
//! Sizes, kinds, exec bits and symlink targets compare exactly, except exec bits where the
//! filesystem stores none. Mtimes compare within the folder's
//! tolerance ([`FolderSettings::mtime_tolerance_ns`]), because the planner's expected mtime
//! may come from a record that a coarse filesystem rounded when it was written. For a file
//! with a known hash this cannot hide an edit, since the file is re-hashed after it moved
//! aside. Directory mtimes are never compared.

mod backend;
mod check;
mod content;
mod identity;
#[cfg(unix)]
mod local;
mod memory;
mod names;
mod probe;
mod steps;
mod trash;
#[cfg(windows)]
mod windows;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use syncroh_core::paths::{NfcPath, Target};
use syncroh_core::planner::{MetadataPlan, ReplacePlan, TrashPlan};

pub(crate) use backend::{Backend, FileRead, FsError, Rename, in_use};
pub use content::TempFile;
#[cfg(unix)]
pub use local::LocalFs;
pub use memory::MemFs;
pub(crate) use probe::CASE_PROBE;
pub(crate) use trash::TrashContents;
pub use trash::{PurgeOutcome, TrashEntry, TrashId, TrashReason};
#[cfg(windows)]
pub use windows::LocalFs;

pub(crate) const MARKER: &[u8] = b".syncroh";
pub(crate) const TMP_DIR: &[u8] = b".syncroh/tmp";
pub(crate) const TRASH_DIR: &[u8] = b".syncroh/trash";
pub(crate) const OUTBOARD_DIR: &[u8] = b".syncroh/outboard";

const DEFAULT_MTIME_TOLERANCE_NS: i64 = 2_000_000_000;

/// Per-folder settings from `syncroh.toml` that change how steps compare the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FolderSettings {
    /// The `mtime_tolerance_s` setting in nanoseconds (decision 53).
    pub mtime_tolerance_ns: i64,
}

impl Default for FolderSettings {
    fn default() -> FolderSettings {
        FolderSettings {
            mtime_tolerance_ns: DEFAULT_MTIME_TOLERANCE_NS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    /// A device, socket or pipe; never synced.
    Other,
}

/// What `lstat` reports for one entry; symlinks are never followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ns: i64,
    /// The owner's execute bit; the only mode bit that syncs (decision 18).
    pub exec: bool,
    /// The filesystem; a scan stops where it changes (decision 56).
    pub dev: u64,
    pub ino: u64,
    /// Changes on every write and metadata change, and cannot be set by users.
    pub ctime_ns: i64,
}

impl Meta {
    /// Same inode in the same state: nothing wrote to it or replaced it in between.
    pub fn same_version(&self, other: &Meta) -> bool {
        self.kind == other.kind
            && self.size == other.size
            && self.mtime_ns == other.mtime_ns
            && self.dev == other.dev
            && self.ino == other.ino
            && self.ctime_ns == other.ctime_ns
    }
}

/// Opens folders. [`LocalFs`] is the real filesystem; [`MemFs`] keeps folders in memory for
/// tests. Storage IO blocks, so async callers run it in `spawn_blocking`.
pub trait Storage: Send + Sync {
    /// Opens the folder at `root`; fails with [`StorageError::MarkerMissing`] when its
    /// `.syncroh` directory is missing (decision 14), and creates `tmp`, `trash` and
    /// `outboard` inside it when they are missing.
    fn open_folder(
        &self,
        root: &Path,
        settings: FolderSettings,
    ) -> Result<FolderHandle, StorageError>;
}

/// One open folder. Cloning shares it.
#[derive(Clone)]
pub struct FolderHandle {
    root: PathBuf,
    backend: Arc<dyn Backend>,
    settings: FolderSettings,
    root_dev: u64,
    target: Target,
}

impl fmt::Debug for FolderHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderHandle")
            .field("root", &self.root)
            .field("settings", &self.settings)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// The result of a step that may move an old entry aside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepOutcome {
    /// The trash entry holding the old entry; `None` when nothing was there or it became the
    /// conflict copy.
    pub trashed: Option<TrashId>,
    /// Where the conflict copy went: the planned name, or a fresh one beside it when that
    /// name was taken meanwhile. `None` with [`OldFile::ConflictCopy`] planned and `trashed`
    /// set means no copy could be made after the new entry was in place; the losing version
    /// is in that trash entry and is not synced.
    ///
    /// [`OldFile::ConflictCopy`]: syncroh_core::planner::OldFile::ConflictCopy
    pub conflict_copy: Option<NfcPath>,
}

/// Why storage refused a step without trying it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("a path component is a symlink")]
    SymlinkInPath,
    #[error("a parent is not a directory")]
    ParentNotDirectory,
    /// An existing parent has another spelling, as on a case-insensitive filesystem.
    #[error("an existing parent is spelled differently")]
    ParentSpelledDifferently,
    /// Two names on disk share this NFC form (decision 38).
    #[error("two names on disk normalize to this path")]
    AmbiguousName,
    #[error("the conflict copy name already exists")]
    ConflictCopyExists,
    #[error("the path to restore to is occupied")]
    Occupied,
    #[error("the path is on another filesystem")]
    CrossesMount,
    #[error("not a regular file")]
    NotARegularFile,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// The node reports this as `Event::MarkerMissing`.
    #[error("the folder marker {root}/.syncroh is missing")]
    MarkerMissing { root: PathBuf },
    /// The disk differs from the step's `expected` state; nothing changed.
    #[error("{path} changed since the step was planned")]
    ConcurrentChange { path: String },
    #[error("refused {path}: {reason}")]
    Refused { path: String, reason: Refusal },
    #[error("no verified content {} in .syncroh/tmp", hex(.content))]
    ContentMissing { content: [u8; 32] },
    #[error("temp file holds {}, expected {}", hex(.actual), hex(.expected))]
    ContentMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error("no trash entry {0}")]
    TrashEntryMissing(TrashId),
    #[error("trash entry {id} is unreadable: {reason}")]
    TrashEntryCorrupt { id: TrashId, reason: String },
    #[error("invalid temp file name {0:?}")]
    InvalidTempName(String),
    #[error("{op} {path}")]
    Io {
        op: &'static str,
        path: String,
        #[source]
        source: io::Error,
    },
}

impl StorageError {
    pub fn is_marker_missing(&self) -> bool {
        matches!(self, StorageError::MarkerMissing { .. })
    }

    /// What went wrong, without the path: the same for every path it happens to.
    pub(crate) fn cause(&self) -> String {
        match self {
            StorageError::ConcurrentChange { .. } => "the disk changed meanwhile".to_owned(),
            StorageError::Refused { reason, .. } => reason.to_string(),
            StorageError::Io { source, .. } => source.to_string(),
            StorageError::ContentMissing { .. } => "its content is missing".to_owned(),
            StorageError::ContentMismatch { .. } => "its content is damaged".to_owned(),
            other => other.to_string(),
        }
    }
}

pub(crate) fn io_error(op: &'static str, path: &str, source: io::Error) -> StorageError {
    StorageError::Io {
        op,
        path: path.to_owned(),
        source,
    }
}

pub(crate) use crate::text::hex;

pub(crate) fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub(crate) fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A process-unique suffix for names in `.syncroh/tmp` and `.syncroh/trash`.
pub(crate) fn unique_suffix() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    format!(
        "{}-{nanos:09}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

pub(crate) fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return name.to_vec();
    }
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    out.push(b'/');
    out.extend_from_slice(name);
    out
}

pub(crate) fn display(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

impl FolderHandle {
    /// Checks the marker, creates the metadata subdirectories and probes what the folder's
    /// filesystem can hold.
    pub(crate) fn open(
        root: &Path,
        backend: Arc<dyn Backend>,
        settings: FolderSettings,
    ) -> Result<FolderHandle, StorageError> {
        let root_meta = backend
            .lstat(b"")
            .map_err(|error| error.into_storage("stat folder root", &root.display().to_string()))?
            .ok_or_else(|| StorageError::MarkerMissing {
                root: root.to_owned(),
            })?;
        let mut folder = FolderHandle {
            root: root.to_owned(),
            backend,
            settings,
            root_dev: root_meta.dev,
            target: Target::default(),
        };
        folder.check_marker()?;
        for dir in [TMP_DIR, TRASH_DIR, OUTBOARD_DIR] {
            folder.make_dir(dir)?;
        }
        folder.target = probe::probe(&folder)?;
        trash::recover(&folder)?;
        folder.clean_temp(now_unix_s())?;
        Ok(folder)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn settings(&self) -> FolderSettings {
        self.settings
    }

    /// What this folder's filesystem can hold, for the planner's config; probed when the
    /// folder opened.
    pub fn target(&self) -> Target {
        self.target
    }

    pub(crate) fn backend(&self) -> &dyn Backend {
        self.backend.as_ref()
    }

    pub(crate) fn root_dev(&self) -> u64 {
        self.root_dev
    }

    pub(crate) fn case_insensitive(&self) -> bool {
        self.target.case_insensitive
    }

    /// Sets the exec bit of a file, or does nothing where the filesystem stores none.
    pub(crate) fn set_exec(&self, raw: &[u8], exec: bool) -> Result<(), FsError> {
        if self.target.no_exec_bit {
            return Ok(());
        }
        self.backend.set_exec(raw, exec)
    }

    pub(crate) fn tolerance(&self) -> i64 {
        self.settings.mtime_tolerance_ns
    }

    /// Fails with [`StorageError::MarkerMissing`] unless `.syncroh` is a directory.
    pub fn check_marker(&self) -> Result<(), StorageError> {
        match self.backend.lstat(MARKER) {
            Ok(Some(meta)) if meta.kind == EntryKind::Dir => Ok(()),
            Ok(_) => Err(StorageError::MarkerMissing {
                root: self.root.clone(),
            }),
            Err(error) => Err(error.into_storage("stat", ".syncroh")),
        }
    }

    fn make_dir(&self, dir: &[u8]) -> Result<(), StorageError> {
        match self.backend.mkdir(dir) {
            Ok(()) | Err(FsError::Exists) => Ok(()),
            Err(error) => Err(error.into_storage("create directory", &display(dir))),
        }
    }

    /// The name on disk and the metadata of the regular file at `path`, if there is one
    /// spelled that way.
    pub(crate) fn file_disk_entry(
        &self,
        path: &NfcPath,
    ) -> Result<Option<(Vec<u8>, Meta)>, StorageError> {
        let found = names::lookup(self, path)?;
        Ok(found
            .meta
            .filter(|meta| !found.alias && meta.kind == EntryKind::File)
            .map(|meta| (found.raw, meta)))
    }

    /// Reads `len` bytes at `offset` from the file at `path`, without following symlinks.
    /// Returns fewer bytes at the end of the file.
    pub fn read_range(
        &self,
        path: &NfcPath,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StorageError> {
        let found = names::lookup(self, path)?;
        let Some(meta) = found.meta.filter(|_| !found.alias) else {
            return Err(io_error(
                "read",
                path.as_str(),
                io::Error::from(io::ErrorKind::NotFound),
            ));
        };
        if meta.kind != EntryKind::File {
            return Err(StorageError::Refused {
                path: path.to_string(),
                reason: Refusal::NotARegularFile,
            });
        }
        let reader = self
            .backend
            .open_read(&found.raw)
            .map_err(|error| error.into_storage("open", path.as_str()))?;
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let mut out = vec![0u8; len.min(meta.size.saturating_sub(offset) as usize)];
        let mut filled = 0;
        while filled < out.len() {
            let read = reader
                .read_at(&mut out[filled..], offset + filled as u64)
                .map_err(|source| io_error("read", path.as_str(), source))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        out.truncate(filled);
        Ok(out)
    }

    /// Puts `plan.record` at its path; see the module docs for the checks.
    pub fn replace(&self, plan: &ReplacePlan) -> Result<StepOutcome, StorageError> {
        steps::replace(self, plan)
    }

    /// Moves the entry at `plan.path` to the trash or its conflict copy name.
    pub fn trash(&self, plan: &TrashPlan) -> Result<StepOutcome, StorageError> {
        steps::trash(self, plan)
    }

    /// Sets a file's mtime and exec bit.
    pub fn set_metadata(&self, plan: &MetadataPlan) -> Result<(), StorageError> {
        steps::set_metadata(self, plan)
    }

    /// Puts a trash entry back at its path, which must be free. Returns that path.
    pub fn restore(&self, id: &TrashId) -> Result<NfcPath, StorageError> {
        trash::restore(self, id)
    }

    /// Every readable trash entry, oldest first.
    pub fn list_trash(&self) -> Result<Vec<TrashEntry>, StorageError> {
        trash::list(self)
    }

    /// Deletes trash entries older than `keep_days` at `now_unix_s` (decision 15). Entries
    /// whose metadata cannot be read are kept; one that fails to delete is listed in the
    /// outcome and the purge goes on.
    pub fn purge_trash(
        &self,
        now_unix_s: u64,
        keep_days: u32,
    ) -> Result<PurgeOutcome, StorageError> {
        trash::purge(self, now_unix_s, keep_days)
    }

    pub(crate) fn sync_dir(&self, dir: &[u8]) -> Result<(), StorageError> {
        self.backend
            .sync_dir(dir)
            .map_err(|error| error.into_storage("sync directory", &display(dir)))
    }
}

/// The on-disk spelling of an existing directory; `None` when it is missing, not a directory,
/// or reached only through a symlink or a file. A path on another filesystem or through a
/// name with two spellings stays an error: what is there cannot be seen.
pub(crate) fn lookup_dir(
    folder: &FolderHandle,
    path: &NfcPath,
) -> Result<Option<Vec<u8>>, StorageError> {
    match names::lookup(folder, path) {
        Ok(found) if !found.alias && found.meta.is_some_and(|meta| meta.kind == EntryKind::Dir) => {
            Ok(Some(found.raw))
        }
        Ok(_) => Ok(None),
        Err(StorageError::Refused { reason, .. })
            if !matches!(reason, Refusal::CrossesMount | Refusal::AmbiguousName) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
