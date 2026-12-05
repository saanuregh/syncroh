// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The planner's events, commands and persisted state.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::crypto::Fingerprint;
use crate::guard::DeleteSource;
use crate::index::{FileRecord, IndexEntry, Kind, SignedBatch};
use crate::paths::{InvalidReason, NfcPath};
use crate::spec::EffectiveSpec;

/// Answers whether a path matches the folder's ignore patterns.
#[derive(Clone)]
pub struct IgnoreMatcher(Arc<dyn Fn(&NfcPath) -> bool + Send + Sync>);

impl IgnoreMatcher {
    pub fn new(matches: impl Fn(&NfcPath) -> bool + Send + Sync + 'static) -> IgnoreMatcher {
        IgnoreMatcher(Arc::new(matches))
    }

    /// Ignores nothing.
    pub fn none() -> IgnoreMatcher {
        IgnoreMatcher::new(|_| false)
    }

    pub fn matches(&self, path: &NfcPath) -> bool {
        (self.0)(path)
    }
}

impl fmt::Debug for IgnoreMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IgnoreMatcher(..)")
    }
}

/// One entry found on disk. A file must carry its BLAKE3 root; one without is skipped until a
/// later scan hashes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedFile {
    pub path: NfcPath,
    pub disk_name: Option<Vec<u8>>,
    pub kind: Kind,
    pub size: u64,
    pub mtime_ns: i64,
    pub exec: bool,
    pub symlink_target: Option<String>,
    pub content: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanScope {
    Full,
    /// These paths and everything below them.
    Paths(Vec<NfcPath>),
}

impl ScanScope {
    pub(super) fn covers(&self, path: &NfcPath) -> bool {
        match self {
            ScanScope::Full => true,
            ScanScope::Paths(paths) => paths.iter().any(|root| is_under(path, root)),
        }
    }
}

/// True for `root` itself and every path below it.
pub(super) fn is_under(path: &NfcPath, root: &NfcPath) -> bool {
    let (path, root) = (path.as_str(), root.as_str());
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// What a scan found; an indexed path in scope that is not in `found` is missing on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanResult {
    pub scope: ScanScope,
    pub found: Vec<ScannedFile>,
}

#[derive(Clone, Debug)]
pub enum Event {
    Scanned(ScanResult),
    RemoteBatch(SignedBatch),
    /// Content requested with [`Command::RequestBlocks`] is complete in `.syncroh/tmp`.
    BlocksReady {
        content: [u8; 32],
    },
    /// The `Replace`, `MoveToTrash` or `SetMetadata` at `path` completed.
    Applied {
        path: NfcPath,
    },
    /// The disk at `path` did not match the step's `expected` state, or the step failed.
    ApplyFailed {
        path: NfcPath,
    },
    /// The user confirmed held deletes (`syncroh folder resume`).
    GuardConfirmed,
    SpecChanged(EffectiveSpec),
    /// The folder's ignore patterns changed (decision 52).
    IgnoreChanged(IgnoreMatcher),
    /// The folder's `.syncroh` marker is gone (decision 14).
    MarkerMissing,
    /// The local index was lost and a new, higher epoch starts: pull the cluster's index, then
    /// rescan (decision 62).
    IndexReset {
        epoch: u64,
    },
    /// Every reachable peer has sent its batches since [`Command::RequestBatches`].
    PullDone,
}

/// A path's state on disk as the planner believes it; storage refuses a step when the disk
/// differs (decision 36). `Dir` means an empty directory: the planner never replaces or trashes
/// a directory while it holds live entries below it, and storage refuses one that is not
/// empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskState {
    Absent,
    File {
        content: Option<[u8; 32]>,
        size: u64,
        mtime_ns: i64,
    },
    Dir,
    Symlink {
        target: String,
    },
}

impl DiskState {
    pub(super) fn of_record(record: &FileRecord) -> DiskState {
        if record.deleted {
            return DiskState::Absent;
        }
        DiskState::of(
            record.kind,
            record.content,
            record.size,
            record.mtime_ns,
            &record.symlink_target,
        )
    }

    pub(super) fn of_scan(file: &ScannedFile) -> DiskState {
        DiskState::of(
            file.kind,
            file.content,
            file.size,
            file.mtime_ns,
            &file.symlink_target,
        )
    }

    fn of(
        kind: Kind,
        content: Option<[u8; 32]>,
        size: u64,
        mtime_ns: i64,
        target: &Option<String>,
    ) -> DiskState {
        match kind {
            Kind::File => DiskState::File {
                content,
                size,
                mtime_ns,
            },
            Kind::Dir => DiskState::Dir,
            Kind::Symlink => DiskState::Symlink {
                target: target.clone().unwrap_or_default(),
            },
        }
    }

    /// Whether `record`'s content is what this state holds; mtime is metadata.
    pub(super) fn holds_content_of(&self, record: &FileRecord) -> bool {
        match (self, record.deleted) {
            (DiskState::Absent, deleted) => deleted,
            (_, true) => false,
            (DiskState::File { content, .. }, false) => {
                record.kind == Kind::File && content.is_some() && *content == record.content
            }
            (DiskState::Dir, false) => record.kind == Kind::Dir,
            (DiskState::Symlink { target }, false) => {
                record.kind == Kind::Symlink && record.symlink_target.as_ref() == Some(target)
            }
        }
    }
}

/// Where the replaced entry goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OldFile {
    Trash,
    /// The local version lost: keep it in the folder under this name.
    ConflictCopy(NfcPath),
}

/// Put `record` at `record.path`: a file from the temp file holding `record.content`, a
/// directory, or a symlink, with the record's mtime and exec bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacePlan {
    pub record: FileRecord,
    pub expected: DiskState,
    pub old: OldFile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashPlan {
    pub path: NfcPath,
    pub expected: DiskState,
}

/// Never issued for directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataPlan {
    pub path: NfcPath,
    pub expected: DiskState,
    pub mtime_ns: i64,
    pub exec: bool,
}

/// Fetch this content from any peer that may read the folder into `.syncroh/tmp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRequest {
    pub path: NfcPath,
    pub content: [u8; 32],
    pub size: u64,
}

/// The highest epoch seen from an author, and the next sequence expected in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorProgress {
    pub epoch: u64,
    pub next_seq: u64,
}

/// Ask peers for every author's batches from `seen` on; authors not listed from sequence 1.
/// Also this device's acknowledgement of what it holds (decision 62).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRequest {
    pub folder: String,
    pub seen: BTreeMap<Fingerprint, AuthorProgress>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseReason {
    MarkerMissing,
    DeleteGuard(DeleteSource),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectReason {
    BadSignature(String),
    WrongFolder,
    UnknownAuthor,
    /// No valid policy is loaded, so nothing is authorized.
    NoPolicy,
    /// The author may not write (or delete, for a tombstone) this path.
    Unauthorized {
        path: NfcPath,
        deleted: bool,
    },
    CounterTooFarAhead {
        path: NfcPath,
    },
    /// The author has since started a newer epoch; this batch is a replay.
    OldEpoch {
        current: u64,
        actual: u64,
    },
    SequenceGap {
        expected: u64,
        actual: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatusEvent {
    BatchRejected {
        author: Fingerprint,
        reason: RejectReason,
    },
    /// A name, or a conflict copy name, that cannot exist on this device (decision 18).
    NameSkipped {
        path: NfcPath,
        reason: InvalidReason,
    },
    /// The policy denies this device's own change: it stays local and unsent (decision 47).
    LocalChangeNotAllowed {
        path: NfcPath,
    },
    CounterOverflow {
        path: NfcPath,
    },
    /// A live file record without a content hash cannot be fetched.
    UnfetchableRecord {
        path: NfcPath,
    },
    /// A step failed and the disk did not change; the path waits for a new event.
    ApplyStuck {
        path: NfcPath,
    },
    SigningFailed {
        message: String,
    },
    PolicyUnavailable {
        message: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Answered by [`Event::BlocksReady`].
    RequestBlocks(BlockRequest),
    /// Answered by [`Event::Applied`] or [`Event::ApplyFailed`], as are the next two.
    Replace(ReplacePlan),
    MoveToTrash(TrashPlan),
    SetMetadata(MetadataPlan),
    /// Answered by [`Event::Scanned`] with the same scope.
    Rescan(ScanScope),
    SendBatch(SignedBatch),
    RequestBatches(BatchRequest),
    PauseFolder(PauseReason),
    Report(StatusEvent),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorState {
    #[serde(with = "crate::wire::fingerprint")]
    pub author: Fingerprint,
    pub progress: AuthorProgress,
}

/// What the index store keeps for a folder. Steps in flight are not kept: a restored planner
/// rescans first, and the remote records those steps came from are in `pending`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerState {
    pub epoch: u64,
    pub next_seq: u64,
    pub progress: Vec<AuthorState>,
    pub entries: Vec<IndexEntry>,
    /// This device's changes the policy refused, which stay local (decision 47).
    pub unsent: Vec<FileRecord>,
    /// Remote records accepted but not yet merged into the index.
    pub pending: Vec<FileRecord>,
    /// An index reset was still pulling or rescanning.
    pub resyncing: bool,
}
