// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local API (decision 40): how the CLI talks to the running daemon; the web UI (`crate::ui`)
//! calls the same handlers in-process.
//!
//! - Transport: a Unix socket, by default `$XDG_RUNTIME_DIR/syncroh/api.sock`, and
//!   `/run/syncroh/api.sock` for the system service. The socket is mode 0600 inside a
//!   directory of mode 0700 that belongs to the daemon's user.
//! - Every connection's peer credentials must name the daemon's own user id; any other user is
//!   sent one refusal and disconnected before a request is read. Root gets no exception.
//! - On Windows the transport is a named pipe instead. The socket path only identifies it (see
//!   `pipe_name.rs`), or names it when it is `\\.\pipe\...`. Only the daemon's user may open the
//!   pipe, and not from another computer; the client checks that this user owns it before it
//!   sends anything, since anyone may take a free pipe name.
//! - Framing as in `syncroh/2`: a u32 big-endian length, then a postcard body of at most
//!   [`MAX_API_FRAME`] bytes. The client sends a [`Request`] carrying [`API_VERSION`]; the
//!   daemon answers each with one [`Response`]. A connection may carry several requests, except
//!   after [`Command::Subscribe`]: the daemon then sends [`Reply::Event`] frames until the
//!   client closes the connection.
//! - One daemon per state directory: it holds an exclusive lock on `daemon.lock` there while
//!   it runs ([`lock_state_dir`]), so a socket file found at start is stale and is
//!   replaced, unless a live daemon still answers on it.
//!
//! The recovery words and the root key never cross the socket: for a change that needs the
//! root, the CLI asks for an [`AdminPlan`](Reply::AdminPlan), a
//! [`RotationPlan`](Reply::RotationPlan) or a [`SnapshotPlan`](Reply::SnapshotPlan), signs
//! its entries in its own short-lived process, and sends only the signed entries
//! ([`Command::ClusterApply`], [`Command::RootRotate`], [`Command::Snapshot`]). Invite links
//! and words do cross it ([`Reply::Invite`], [`Command::DeviceJoin`]): they are short-lived,
//! single-use, and the daemon never logs or stores them.

pub mod server;

pub(crate) mod folder_rows;
pub(crate) mod handlers;
mod not_stored;
pub(crate) mod overview;
pub(crate) mod snapshot;

mod client;
mod frames;
mod lock;
mod pairing;
#[cfg(windows)]
mod pipe_name;
mod proposals;

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Entry, EntryBody, LogHash};
use syncroh_core::spec::ClusterSpec;

#[cfg(windows)]
pub use client::daemon_process;
pub use client::{ClientError, EventStream, call, subscribe};
pub use frames::{read_frame, write_frame};
pub use handlers::handle;
pub use lock::{LockError, StateLock, lock_state_dir};
pub use not_stored::{NotStoredRow, WhyNotStored};
pub use overview::{FolderOverview, Health, Need, NeedKind, Overview, State, folder_page};
pub use server::{ApiListener, ServeError, serve};

/// The request format version; a daemon refuses any other.
pub const API_VERSION: u32 = 18;
/// The largest request or response body.
pub const MAX_API_FRAME: usize = 1024 * 1024;
/// Roughly how many bytes of rows one page of a listing holds, well under [`MAX_API_FRAME`].
pub const PAGE_BYTES: usize = 256 * 1024;
/// The socket's file name inside its directory.
pub const SOCKET_FILE_NAME: &str = "api.sock";
/// The lock file in the state directory that one daemon holds while it runs.
pub const LOCK_FILE_NAME: &str = "daemon.lock";
/// The longest socket path the OS accepts, in bytes: `sun_path` less its closing NUL.
#[cfg(target_vendor = "apple")]
pub const MAX_SOCKET_PATH_BYTES: usize = 103;
/// The longest socket path the OS accepts, in bytes: `sun_path` less its closing NUL.
#[cfg(not(target_vendor = "apple"))]
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub api: u32,
    pub command: Command,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Command {
    Status,
    /// The device's state in words and what waits for the user ([`Reply::Overview`]).
    Overview,
    /// Pauses or continues syncing on this device, across restarts too (`syncroh pause`).
    /// Not `folder resume`, which confirms held deletes.
    SetPaused {
        paused: bool,
    },
    /// Stops the daemon, as SIGTERM does, once this is answered.
    Shutdown,
    /// This device's fingerprint and EndpointId.
    DeviceKey,
    /// Moves the device key from the state directory into the OS keychain (decision 16).
    KeyStoreInKeychain,
    DeviceList,
    /// Removes a device from the cluster spec and applies it.
    DeviceRemove {
        name: String,
    },
    /// Adds a folder to `syncroh.toml`; `path` must be absolute.
    FolderAdd {
        id: String,
        path: PathBuf,
        ignore: Vec<String>,
    },
    FolderList,
    FolderRemove {
        id: String,
    },
    /// Shares a folder in the cluster spec with these devices and applies it.
    FolderShare {
        id: String,
        devices: Vec<String>,
    },
    FolderResume {
        id: String,
    },
    FolderReject {
        id: String,
    },
    /// Pushes this send-only device's version of every out-of-sync path.
    FolderOverride {
        id: String,
    },
    /// The path and `.syncroh/identity` of a folder stopped by an identity mismatch.
    FolderBinding {
        id: String,
    },
    /// Binds such a folder to the directory at its path and starts it.
    FolderRebind {
        id: String,
    },
    /// The spec at log entry `at`, or at the head, with `base` set to that entry (`cluster
    /// export`, and `diff`'s comparisons).
    ClusterExport {
        at: Option<LogHash>,
    },
    /// What the root must sign before `spec`, which adds admins, can be applied.
    PrepareAdminApply {
        spec: ClusterSpec,
    },
    /// Appends `root_signed` (the signed entries of an [`Reply::AdminPlan`], or none), then
    /// `spec`: signed here with this device's admin key unless the last root-signed entry is
    /// already the spec update. Without root-signed entries, a change that needs more admins'
    /// approvals than this one's becomes a proposal ([`Reply::Proposed`]).
    ClusterApply {
        spec: ClusterSpec,
        root_signed: Vec<Entry>,
    },
    /// The open proposals.
    ProposalList,
    /// Adds this device's approval to an open proposal; [`Reply::Applied`] once it has every
    /// approval it needs, otherwise [`Reply::Proposed`].
    ProposalApprove {
        id: LogHash,
    },
    ClusterStatus,
    /// What `root rotate` must sign; refused while the log is forked or a member must upgrade.
    PrepareRootRotate,
    /// Appends a root rotation signed by the head's root and the new root.
    RootRotate {
        entry: Entry,
    },
    AdminDemote {
        name: String,
    },
    /// The snapshot of the log head for the root to sign; refused while the log is forked
    /// or a member must upgrade.
    PrepareSnapshot,
    /// Appends a snapshot signed by the head's root and prunes the entries before it.
    Snapshot {
        entry: Entry,
    },
    /// One page of conflict copies, from row `start`; [`Reply::Conflicts`] names the next.
    ConflictList {
        start: usize,
    },
    /// One page of a folder's trash, from row `start`; [`Reply::Trash`] names the next.
    TrashList {
        folder: String,
        start: usize,
    },
    TrashRestore {
        folder: String,
        id: String,
    },
    /// Re-reads `syncroh.toml`, as SIGHUP does.
    Reload,
    /// Waits for `Node::sync_once`: a scan of every folder, a pull from every connected peer,
    /// and the work they lead to.
    Sync,
    /// Deletes the archived log entries and batches from the index store.
    StoreVacuum,
    /// Turns the connection into an event stream: [`Reply::Subscribed`], then one
    /// [`Reply::Event`] per change until the client closes it. Nothing else is read from it.
    Subscribe,
    /// Opens an invite for a new device named `name`, a member of each folder
    /// ([`Reply::Invite`]); admin only.
    DeviceInvite {
        name: String,
        folders: Vec<String>,
    },
    /// Joins the cluster of an invite, given its link or its 12 words: [`Reply::Joined`] for a
    /// link, [`Reply::ConfirmRoot`] for words.
    DeviceJoin {
        link_or_words: String,
    },
    /// Confirms the root a words join showed (`sha384:...`): [`Reply::Joined`].
    DeviceJoinConfirm {
        root: String,
    },
    /// A one-time login link for the web UI ([`Reply::UiLogin`]): valid for one use within two
    /// minutes. Refused while the daemon serves no UI.
    UiLogin {
        /// The page to open, such as `/` or [`Need::page`].
        page: String,
    },
}

/// A coarse change notice after [`Command::Subscribe`] (M3 decision 9); clients refetch what
/// they show, since an event carries no detail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// The folder's status (state, counts, busy) may have changed, or it was added or removed.
    Folder(String),
    /// The cluster spec changed.
    Cluster,
    /// A peer connected or went away.
    Peers,
    /// The user paused or continued syncing on this device.
    Paused,
    /// The subscriber fell behind and missed events; it should refetch everything.
    Lagged,
}

pub type Response = Result<Reply, ApiError>;

/// A refused or failed request, with the error's whole cause chain as text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    pub fn new(message: impl Into<String>) -> ApiError {
        ApiError {
            message: message.into(),
        }
    }

    /// The error and each of its sources, joined by ": ".
    pub fn from_error(error: &(dyn std::error::Error + 'static)) -> ApiError {
        ApiError {
            message: crate::text::error_chain(error),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Status(StatusReply),
    Overview(Overview),
    DeviceKey(DeviceKey),
    /// For [`Command::KeyStoreInKeychain`]: the keychain entry that now holds the key.
    KeyStoredInKeychain {
        service: String,
        account: String,
    },
    Devices(Vec<DeviceRow>),
    Folders(Vec<FolderRow>),
    Spec(ClusterSpec),
    AdminPlan {
        /// The parent of the first entry to sign, and the spec's required base.
        head: LogHash,
        /// The head branch's root (`sha384:...`); the CLI checks its key against it.
        root: String,
        /// Admin certificate bodies to sign in order, each on top of the previous one.
        certificates: Vec<EntryBody>,
        /// The spec update must be root-signed too, on top of the certificates.
        sign_spec_as_root: bool,
    },
    /// For [`Command::PrepareRootRotate`].
    RotationPlan {
        /// The rotation's parent.
        head: LogHash,
        /// The head branch's root (`sha384:...`), which must sign with the new root.
        root: String,
        /// The genesis root (`sha384:...`), which stays the cluster ID.
        cluster_id: String,
    },
    /// For [`Command::PrepareSnapshot`].
    SnapshotPlan {
        /// The unsigned snapshot.
        entry: Entry,
        /// The head branch's root (`sha384:...`), which alone signs it.
        root: String,
    },
    /// For [`Command::Snapshot`]: the new head and the entries moved to the archive.
    Snapshotted {
        head: String,
        archived: usize,
    },
    /// Log entries appended, and the new head.
    Applied {
        entries: usize,
        head: String,
    },
    ClusterStatus(ClusterStatusReply),
    /// A change that waits for more admins' approvals.
    Proposed(ProposalRow),
    Proposals(Vec<ProposalRow>),
    Conflicts {
        rows: Vec<ConflictRow>,
        /// The `start` of the next page, if any.
        next: Option<usize>,
    },
    Trash {
        rows: Vec<TrashRow>,
        next: Option<usize>,
    },
    Restored {
        path: String,
    },
    Reloaded(ReloadSummary),
    /// For [`Command::FolderBinding`]: the identity file's text, `None` when missing.
    Binding {
        path: PathBuf,
        found: Option<String>,
    },
    Done,
    /// What [`Command::Sync`] left: files still changing, as (folder, path).
    Synced {
        still_changing: Vec<(String, String)>,
    },
    /// For [`Command::StoreVacuum`]: the archived rows deleted.
    Vacuumed {
        rows: u64,
    },
    /// For [`Command::Subscribe`]: events follow.
    Subscribed,
    /// One change after [`Reply::Subscribed`]; the client refetches what it shows.
    Event(Event),
    /// For [`Command::DeviceInvite`]. Secret: show it to the user only.
    Invite {
        link: String,
        words: Vec<String>,
        /// The cluster root (`sha384:...`), which a words joiner must confirm.
        root: String,
        /// Unix seconds.
        expires_s: u64,
    },
    /// The device pins the cluster now and dials the inviter to be enrolled; with a
    /// `proposal`, the inviter's change waits for more admins' approvals first.
    Joined {
        root: String,
        proposal: Option<LogHash>,
    },
    /// A words join waits for [`Command::DeviceJoinConfirm`] with this root (`sha384:...`).
    ConfirmRoot {
        root: String,
        cluster_id: String,
        /// The inviting device's fingerprint.
        inviter: String,
    },
    /// For [`Command::UiLogin`]. Secret until used: give it to the user's browser only.
    UiLogin {
        url: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKey {
    pub name: String,
    /// `sha384:` and 96 hex digits, as `cluster.toml` writes it.
    pub fingerprint: String,
    /// 64 hex digits, as `cluster.toml` writes it.
    pub endpoint_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StatusReply {
    pub device: DeviceKey,
    pub enrolled: bool,
    /// Whether the user paused syncing on this device.
    pub paused: bool,
    pub key_backend: String,
    /// Connected peers by spec name.
    pub peers: Vec<String>,
    pub folders: Vec<FolderRow>,
    /// The spec's admins; `status` warns while there is only one (decision 29).
    pub admins: Vec<String>,
    pub cluster_changes_conflict: bool,
    /// The head's root (`sha384:...`) when it is not the root this daemon is pinned to.
    pub root_rotated_to: Option<String>,
    pub competing_root_rotations: bool,
    /// An entry arrived for history this device pruned and was refused; cluster changes
    /// are frozen until a merge.
    pub pruned_history_conflict: bool,
    /// Entries in the membership log; `status` suggests a snapshot above
    /// [`SNAPSHOT_SUGGESTED_ENTRIES`].
    pub log_entries: usize,
    /// Whether `syncroh.toml` pins a cluster root; a device that pins none can only join one.
    pub in_cluster: bool,
    /// Why the web UI is not served although `[ui] enable` is on, such as its address being in
    /// use.
    pub ui_warning: Option<String>,
}

/// The log size from which `status` suggests `cluster snapshot`.
pub const SNAPSHOT_SUGGESTED_ENTRIES: usize = 1000;

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceRow {
    pub name: String,
    pub fingerprint: String,
    pub endpoint_id: String,
    pub groups: Vec<String>,
    pub admin: bool,
    pub this_device: bool,
    pub connected: bool,
    /// The newest acknowledgement this device holds from it for any folder they share (Unix
    /// seconds, its signing time capped at this device's clock); `None` when never heard.
    pub heard_s: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FolderRow {
    pub id: String,
    pub path: PathBuf,
    /// `running`, `paused: <reason>`, `stopped: <reason>` or `failed: <reason>`.
    pub state: String,
    pub busy: bool,
    pub pending_fetches: usize,
    pub conflicts: usize,
    pub not_scanned: usize,
    /// Other devices the spec shares the folder with.
    pub shared_with: Vec<String>,
    /// Deletes the delete guard holds until `folder resume`.
    pub held_deletes: PathSample,
    /// This device's edits the policy refuses (receive-only, say), kept local and unsent.
    pub unsent: PathSample,
    /// Paths where an incoming conflicting edit waits until this device holds the file.
    pub waiting_scan: PathSample,
    /// On a send-only device, paths whose incoming changes it did not apply.
    pub out_of_sync: PathSample,
    /// What the cluster holds and this device cannot store.
    pub not_stored: Vec<NotStoredRow>,
    /// The devices in `shared_with`, each with when its latest acknowledgement of the folder
    /// was signed (Unix seconds), if one arrived.
    pub acks: Vec<MemberHeard>,
    /// Members that have not acknowledged all of this device's history yet, which compacting
    /// it waits for; a member that refused one of its batches waits forever.
    pub compaction_waits_on: Vec<String>,
    /// Members silent past the cluster's absence limit, which compaction no longer waits for.
    pub absent: Vec<String>,
}

/// A member of a folder and when it was last heard acknowledging it.
#[derive(Debug, Serialize, Deserialize)]
pub struct MemberHeard {
    pub name: String,
    pub heard_s: Option<u64>,
}

/// A count of paths and the first few of them.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PathSample {
    pub count: usize,
    pub sample: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClusterStatusReply {
    pub cluster_name: String,
    pub head: String,
    pub entries: usize,
    /// The other branch heads while cluster changes conflict (decision 28).
    pub other_heads: Vec<String>,
    /// What `cluster apply` merges with while cluster changes are frozen.
    pub merge_with: Option<String>,
    pub admins: Vec<String>,
    pub folders: usize,
    /// One row per device in the head's spec.
    pub devices: Vec<DeviceHeadRow>,
}

/// An open proposal (plan M2 decision 10).
#[derive(Debug, Serialize, Deserialize)]
pub struct ProposalRow {
    pub id: LogHash,
    /// The proposer's name in the head's spec, or its fingerprint (`sha384:...`).
    pub proposer: String,
    /// Every signer by name (or fingerprint), the proposer first.
    pub signers: Vec<String>,
    /// Signatures that count toward `required`: distinct effective admins.
    pub approvals: usize,
    pub required: usize,
    pub created_s: u64,
    pub expires_s: u64,
    /// The proposed change; its parent is the log head.
    pub body: EntryBody,
}

/// Which spec version a device runs: the log heads it last announced to this device.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceHeadRow {
    pub name: String,
    pub this_device: bool,
    pub connected: bool,
    /// Empty when the device never exchanged logs with this one.
    pub heads: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConflictRow {
    pub folder: String,
    pub path: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TrashRow {
    pub id: String,
    pub path: String,
    /// `replaced` or `deleted`.
    pub reason: String,
    /// `file`, `dir` or `symlink`.
    pub kind: String,
    pub size: u64,
    pub trashed_at_s: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ReloadSummary {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub restarted: Vec<String>,
    pub ignore_changed: Vec<String>,
    pub needs_restart: Vec<String>,
}

/// `sha384:` and the hex digits, as `cluster.toml` writes a fingerprint.
pub fn fingerprint_text(fingerprint: &Fingerprint) -> String {
    format!("sha384:{fingerprint}")
}
