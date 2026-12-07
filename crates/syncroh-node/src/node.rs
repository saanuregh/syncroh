// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`Node`]: one device's running engine. It wires each configured folder's planner to its
//! storage, scanner, watcher and saved state, and every folder to the transport.
//!
//! One task, the event loop (`run.rs`), owns every planner. It takes scan results, step
//! results, session events and calls from the [`Node`] handle, feeds them to the planners and
//! executes the commands they return (`commands.rs`). Disk work runs on blocking threads and
//! network work on its own tasks; both report back to the loop, which never waits on the
//! network. It waits on index store commits, which are short and must finish before a batch
//! goes out (the write-ahead rule of `Command::SendBatch`), and on opening a folder (`open.rs`),
//! which runs on a blocking thread but holds the loop until done: storage then finishes
//! interrupted trash moves and removes day-old temp files, which takes as long as that
//! folder's `.syncroh/trash` and `.syncroh/tmp` need.

mod acks;
mod admin;
mod commands;
mod control;
mod fetches;
mod folder;
mod locator;
mod open;
mod peers;
mod proposals;
mod rotation;
mod run;
mod scans;
mod snapshot;
mod state_dir;
mod sync;
mod upgrade;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use iroh::endpoint::Endpoint;
use iroh::{EndpointId, SecretKey};
use syncroh_core::crypto::{Fingerprint, SigningKey};
use syncroh_core::index::IndexEntry;
use syncroh_core::log::{Entry, EntryBody, Log, LogError, LogHash, THRESHOLD_VERSION};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{Event, PauseReason, StatusEvent};
use syncroh_core::spec::ClusterSpec;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::config::{self, Config, ConfigError, FolderConfig};
use crate::keys::{KeyBackend, KeyError};
use crate::scan::WatchSettings;
use crate::storage::{StorageError, TrashEntry, TrashId};
use crate::store::{Store, StoreError};
use crate::transport::{
    BindEndpointError, ClusterIdentity, NetworkConfig, SessionError, Transport, bind_endpoint,
    blocking,
};

pub use admin::AdminPlan;
use control::Control;
pub use proposals::ApplyOutcome;
pub use rotation::RotationPlan;
use run::Engine;
pub use snapshot::SnapshotPlan;
pub use state_dir::create_state_dir;

pub const STORE_FILE_NAME: &str = "index.redb";
const STOP_RELEASE_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

pub type BindFuture = Pin<Box<dyn Future<Output = Result<Endpoint, BindEndpointError>> + Send>>;
/// Binds an endpoint with the routing key it is given.
pub type EndpointBinder = Box<dyn FnOnce(SecretKey) -> BindFuture + Send>;

/// Where a node keeps its files, and what tests and embedders replace.
pub struct NodeOptions {
    /// `syncroh.toml`.
    pub config_path: PathBuf,
    /// The index store and, with the file backend, the device key. Created with mode 0700.
    pub state_dir: PathBuf,
    /// Binds the endpoint instead of `[network]`, for tests and embedders. It gets the
    /// device's routing key and must use the syncroh provider, QUIC limits and ALPN (see
    /// `transport::bind_endpoint`).
    pub bind: Option<EndpointBinder>,
    pub watch: WatchSettings,
}

impl NodeOptions {
    pub fn new(config_path: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> NodeOptions {
        NodeOptions {
            config_path: config_path.into(),
            state_dir: state_dir.into(),
            bind: None,
            watch: WatchSettings::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Keys(#[from] KeyError),
    #[error("index store")]
    Store(#[from] StoreError),
    #[error("creating the state directory {path}")]
    StateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the state directory {path} belongs to user {uid}, not to this user")]
    StateDirOwner { path: PathBuf, uid: u32 },
    #[error("network.relay_token_file is not supported yet; remove it from syncroh.toml")]
    RelayTokenUnsupported,
    #[error("the endpoint's id {found} is not this device's routing key {expected}")]
    WrongEndpoint {
        expected: EndpointId,
        found: EndpointId,
    },
    #[error(transparent)]
    Bind(#[from] BindEndpointError),
    #[error("transport")]
    Transport(#[from] SessionError),
    #[error("membership log")]
    Log(#[from] LogError),
    #[error("folder {0:?} is not running")]
    NoFolder(String),
    #[error("this device is not send-only for folder {0:?}; only a send-only device overrides")]
    NotSendOnly(String),
    #[error("folder storage")]
    Storage(#[from] StorageError),
    #[error("the node has stopped")]
    Stopped,
    #[error(
        "admin {0:?} needs a root-signed certificate, which needs its full public key, and this \
         device has not met it: let that device connect to this one once, or run the \
         promotion on that device"
    )]
    AdminKeyUnknown(String),
    #[error("the root-signed entries are not acceptable: {0}")]
    BadRootEntries(&'static str),
    #[error("refusing to apply the spec: {0}")]
    SpecRefused(String),
    #[error("folder {0:?} is not stopped by an identity mismatch; there is nothing to rebind")]
    NotMismatched(String),
    #[error(
        "syncroh.toml sets cluster.id = \"sha384:{configured}\", but this device's membership \
         log belongs to cluster sha384:{log}; correct or remove cluster.id"
    )]
    ClusterIdMismatch {
        configured: Fingerprint,
        log: Fingerprint,
    },
    #[error("every member must run protocol {version} first; upgrade {}", .lagging.join(", "))]
    MembersMustUpgrade { version: u32, lagging: Vec<String> },
}

/// Where a folder stopped by [`FolderState::IdentityMismatch`] points, and the
/// `.syncroh/identity` found there (`None` when missing).
#[derive(Clone, Debug)]
pub struct FolderBinding {
    pub path: PathBuf,
    pub found: Option<Vec<u8>>,
}

/// A running node. Dropping it without [`Node::stop`] aborts the event loop without a final
/// save; the saved state is then the last one written while running.
pub struct Node {
    control: mpsc::UnboundedSender<Control>,
    task: JoinHandle<()>,
    config_path: PathBuf,
    store: Arc<Store>,
    transport: Transport,
    key: Arc<SigningKey>,
    device: Fingerprint,
    /// The device name from the config the node started with; a reload keeps it.
    name: String,
    root: Fingerprint,
    /// Serializes cluster applies, each of which extends the stored log.
    applying: Mutex<()>,
    /// Serializes config edits with the reload that follows, so no edit is lost.
    editing: Mutex<()>,
}

/// What [`Node::status`] reports.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub device: Fingerprint,
    /// False while the device waits for a member to bring it the membership log (headless
    /// enrollment); no folder runs until then.
    pub enrolled: bool,
    pub endpoint_id: EndpointId,
    pub key_backend: KeyBackend,
    pub peers: Vec<PeerStatus>,
    pub folders: Vec<FolderStatus>,
    /// The membership log heads each device last announced to this one, connected or not:
    /// which spec version it runs (decision 26).
    pub log_heads: BTreeMap<Fingerprint, Vec<LogHash>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    pub device: Fingerprint,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct FolderStatus {
    pub id: String,
    pub path: PathBuf,
    pub state: FolderState,
    /// Scans, steps, fetches or pulls are in progress.
    pub busy: bool,
    /// Content waiting for a peer to fetch it from.
    pub pending_fetches: usize,
    /// Conflict copies this node made since it started.
    pub conflicts: Vec<NfcPath>,
    /// Paths the last scans could not see (mount boundaries, unreadable, NFC twins).
    pub not_scanned: Vec<NfcPath>,
    /// The latest planner reports, oldest first.
    pub reports: Vec<StatusEvent>,
    /// Deletes the delete guard holds until `syncroh folder resume`.
    pub held_deletes: Detail,
    /// This device's changes the policy refused (a receive-only device's edits, say), which
    /// stay local and unsent (decision 47).
    pub unsent: Detail,
    /// Paths where an incoming conflicting edit waits until this device holds the file
    /// (decision 68).
    pub waiting_scan: Detail,
    /// On a send-only device, paths whose incoming changes it did not apply (M2 decision 19).
    pub out_of_sync: Detail,
}

/// How many paths are in some state, and the first [`Detail::SAMPLE`] of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Detail {
    pub count: usize,
    pub sample: Vec<NfcPath>,
}

impl Detail {
    pub const SAMPLE: usize = 10;

    pub(crate) fn of<'a>(paths: impl Iterator<Item = &'a NfcPath>) -> Detail {
        let mut detail = Detail::default();
        for path in paths {
            if detail.sample.len() < Detail::SAMPLE {
                detail.sample.push(path.clone());
            }
            detail.count += 1;
        }
        detail
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderState {
    Running,
    Paused(PauseReason),
    /// The folder has saved state, but `.syncroh/identity` in its directory is missing or
    /// names another folder or device, as when the path points at another folder's directory
    /// or at an unmounted disk's mount point; it stays stopped until the directory is right.
    IdentityMismatch,
    /// The folder could not start or hit an error it cannot continue past.
    Failed(String),
}

/// What [`Node::sync_once`] left unfinished.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Files that were still changing: they changed while hashed, and again on the one retry
    /// `sync_once` waits for. They are synced once they settle.
    pub still_changing: Vec<(String, NfcPath)>,
}

/// What [`Node::reload`] changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReloadOutcome {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Folders restarted with new settings (path, guard, mtime tolerance).
    pub restarted: Vec<String>,
    /// Folders whose ignore patterns changed in place.
    pub ignore_changed: Vec<String>,
    /// Settings that take effect only after a restart.
    pub needs_restart: Vec<&'static str>,
}

impl Node {
    /// Loads the config, opens the index store, loads the device keys, verifies the
    /// membership log from the pinned root, binds the endpoint and starts every folder. A
    /// store without a log starts unenrolled: no folder runs until a member dials this device
    /// with a log from the pinned root that lists it (headless enrollment, decision 26).
    pub async fn start(options: NodeOptions) -> Result<Node, NodeError> {
        let NodeOptions {
            config_path,
            state_dir,
            bind,
            watch,
        } = options;
        let (config, store, keys) = {
            let config_path = config_path.clone();
            blocking(move || state_dir::open_state(&config_path, &state_dir)).await?
        };
        if config.network.relay_token_file.is_some() {
            return Err(NodeError::RelayTokenUnsupported);
        }
        let cluster_id = rotation::cluster_id(&store, &config).await?;
        let secret = keys.endpoint_secret()?;
        let endpoint = match bind {
            Some(bind) => bind(secret.clone()).await?,
            None => bind_endpoint(network_config(&config, secret.clone())).await?,
        };
        if endpoint.id() != secret.public() {
            endpoint.close().await;
            return Err(NodeError::WrongEndpoint {
                expected: secret.public(),
                found: endpoint.id(),
            });
        }
        let key = Arc::new(keys.signing_key()?);
        let device = key.public().fingerprint();
        let root = config.cluster_root;
        let cluster = ClusterIdentity {
            root,
            id: cluster_id,
        };
        let name = config.device.name.clone();
        let locator = locator::Locator::default();
        let (transport, events) = {
            let (store, identity, content) = (store.clone(), keys.signing_key()?, locator.lookup());
            let endpoint = endpoint.clone();
            blocking(move || {
                Transport::awaiting_enrollment(endpoint, identity, cluster, store, content)
            })
            .await?
        };
        let (control, control_rx) = mpsc::unbounded_channel();
        let engine = Engine::new(run::EngineParts {
            store: store.clone(),
            transport: transport.clone(),
            key: key.clone(),
            backend: keys.backend(),
            config,
            cluster_id,
            watch,
            locator,
        })
        .await;
        let task = tokio::spawn(engine.run(control_rx, events));
        Ok(Node {
            control,
            task,
            config_path,
            store,
            transport,
            key,
            device,
            name,
            root,
            applying: Mutex::new(()),
            editing: Mutex::new(()),
        })
    }

    pub fn device(&self) -> Fingerprint {
        self.device
    }

    /// This device's name, as the config the node started with gives it.
    pub fn device_name(&self) -> &str {
        &self.name
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.transport.endpoint().id()
    }

    pub fn endpoint(&self) -> &Endpoint {
        self.transport.endpoint()
    }

    /// Scans every folder, asks every reachable peer for what it has, and returns once that
    /// work is done: the scans and pulls it started, the steps and fetches they led to, and
    /// one retry of each file that changed while hashed. Later changes (the watcher's) do not
    /// hold it up, nor does content waiting for a peer that is not connected
    /// ([`FolderStatus::pending_fetches`] shows it).
    pub async fn sync_once(&self) -> Result<SyncReport, NodeError> {
        self.call(Control::SyncOnce).await
    }

    pub async fn status(&self) -> Result<NodeStatus, NodeError> {
        self.call(Control::Status).await
    }

    /// The index entry at `path`, if the folder runs and has one.
    pub async fn index_entry(
        &self,
        folder: &str,
        path: &NfcPath,
    ) -> Result<Option<IndexEntry>, NodeError> {
        let (folder, path) = (folder.to_owned(), path.clone());
        self.call(|reply| Control::Entry(folder, path, reply)).await
    }

    /// Re-reads `syncroh.toml` and applies the difference.
    pub async fn reload(&self) -> Result<ReloadOutcome, NodeError> {
        let _editing = self.editing.lock().await;
        self.reload_locked().await
    }

    async fn reload_locked(&self) -> Result<ReloadOutcome, NodeError> {
        let path = self.config_path.clone();
        let config = blocking(move || Config::load(&path)).await?;
        self.call(|reply| Control::Reload(Box::new(config), reply))
            .await
    }

    /// Adds a folder to `syncroh.toml` (keeping its comments), creates its directory when
    /// missing, and starts it; starting makes the `.syncroh` marker of a folder without saved
    /// state (`open.rs`). Refused for a managed config.
    pub async fn add_folder(&self, folder: FolderConfig) -> Result<ReloadOutcome, NodeError> {
        let _editing = self.editing.lock().await;
        let path = self.config_path.clone();
        blocking(move || -> Result<(), NodeError> {
            // Validate the whole edit before anything is created on disk.
            let edit = config::prepare_add_folder(&path, &folder)?;
            std::fs::create_dir_all(&folder.path).map_err(|source| ConfigError::Write {
                path: folder.path.clone(),
                source,
            })?;
            edit.commit()?;
            Ok(())
        })
        .await?;
        self.reload_locked().await
    }

    /// Removes a folder from `syncroh.toml` and stops it; its files and saved state stay.
    pub async fn remove_folder(&self, id: &str) -> Result<ReloadOutcome, NodeError> {
        let _editing = self.editing.lock().await;
        let (path, id) = (self.config_path.clone(), id.to_owned());
        blocking(move || config::remove_folder(&path, &id)).await?;
        self.reload_locked().await
    }

    /// The path and identity file of a folder stopped by an identity mismatch.
    pub async fn folder_binding(&self, folder: &str) -> Result<FolderBinding, NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::Binding(folder, reply)).await?
    }

    /// Binds a folder stopped by an identity mismatch to the directory at its path and starts
    /// it (`syncroh folder rebind`). Its saved state is kept, so files missing from that
    /// directory are deletes, which the delete guard holds past its threshold. The config is
    /// not edited, so this works for a managed config too.
    pub async fn rebind_folder(&self, folder: &str) -> Result<(), NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::Rebind(folder, reply)).await?
    }

    /// Confirms the deletes a folder's delete guard holds (`syncroh folder resume`).
    pub async fn resume_folder(&self, folder: &str) -> Result<(), NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::GuardDecision(folder, Event::GuardConfirmed, reply))
            .await?
    }

    /// Undoes the deletes a folder's delete guard holds (`syncroh folder reject`).
    pub async fn reject_folder(&self, folder: &str) -> Result<(), NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::GuardDecision(folder, Event::GuardRejected, reply))
            .await?
    }

    /// Pushes this send-only device's version of every out-of-sync path
    /// (`syncroh folder override`).
    pub async fn override_folder(&self, folder: &str) -> Result<(), NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::Override(folder, reply)).await?
    }

    pub async fn list_trash(&self, folder: &str) -> Result<Vec<TrashEntry>, NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::ListTrash(folder, reply)).await?
    }

    /// Puts a trash entry back at its path and scans it; returns the path.
    pub async fn restore_trash(&self, folder: &str, id: TrashId) -> Result<NfcPath, NodeError> {
        let folder = folder.to_owned();
        self.call(|reply| Control::RestoreTrash(folder, id, reply))
            .await?
    }

    /// Present files whose names have the conflict-copy pattern, by folder, read from each
    /// running folder's index, so copies made before a restart or by other devices count.
    pub async fn conflict_copies(&self) -> Result<Vec<(String, NfcPath)>, NodeError> {
        self.call(Control::Conflicts).await
    }

    /// The membership log as stored, verified from the pinned root.
    pub async fn log(&self) -> Result<Log, NodeError> {
        let (store, root) = (self.store.clone(), self.root);
        let refused = self.transport.refused_late();
        blocking(move || rotation::stored_log(&store, &root, refused)).await
    }

    /// `cluster apply`: signs `spec` with this device's key (an admin's, for the log to accept
    /// it), appends it to the log, stores it, and hands it to the transport and every
    /// planner. The spec's `base` must be the current head (decision 50), and it must pass
    /// [`crate::spec_rules::check`]. With `approvals` above 1 the entry is version 2
    /// ([`Entry::with_approvals`]) and must meet its approval threshold.
    pub async fn apply_spec(&self, spec: ClusterSpec) -> Result<Entry, NodeError> {
        self.append_spec(spec, false).await
    }

    /// [`Node::apply_spec`]; with `merge`, while cluster changes are frozen the entry is a
    /// merge with [`Log::merge_target`] instead of being refused.
    pub(crate) async fn append_spec(
        &self,
        spec: ClusterSpec,
        merge: bool,
    ) -> Result<Entry, NodeError> {
        crate::spec_rules::check(&spec).map_err(NodeError::SpecRefused)?;
        let gate = self.version_gate(spec.min_version.max(THRESHOLD_VERSION));
        let _applying = self.applying.lock().await;
        let (store, root, key) = (self.store.clone(), self.root, self.key.clone());
        let refused = self.transport.refused_late();
        let entry = blocking(move || -> Result<Entry, NodeError> {
            let mut log = rotation::stored_log(&store, &root, refused)?;
            let needed = if log.current_spec().approvals > 1 {
                spec.min_version.max(THRESHOLD_VERSION)
            } else {
                spec.min_version
            };
            rotation::gate_below(&log, needed, gate)?;
            let body = if merge {
                log.spec_change(spec)
            } else {
                EntryBody::SpecUpdate { spec }
            };
            let entry = log.append(body, &key)?;
            store.put_log_entries(std::slice::from_ref(&entry))?;
            Ok(entry)
        })
        .await?;
        if self.transport.reload_log().await? {
            let spec = self.transport.spec();
            let _ = self.control.send(Control::SpecApplied(Box::new(spec)));
        }
        Ok(entry)
    }

    /// Finishes running steps, saves every folder's state, closes the endpoint and waits
    /// briefly for session tasks to let go of the store.
    pub async fn stop(mut self) -> Result<(), NodeError> {
        let (reply, done) = oneshot::channel();
        if self.control.send(Control::Stop(reply)).is_ok() {
            let _ = done.await;
        }
        let _ = (&mut self.task).await;
        self.transport.endpoint().close().await;
        self.transport.wait_released(STOP_RELEASE_LIMIT).await;
        Ok(())
    }

    async fn call<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Control,
    ) -> Result<T, NodeError> {
        let (reply, answer) = oneshot::channel();
        self.control
            .send(make(reply))
            .map_err(|_| NodeError::Stopped)?;
        answer.await.map_err(|_| NodeError::Stopped)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn network_config(config: &Config, secret_key: SecretKey) -> NetworkConfig {
    NetworkConfig {
        secret_key,
        relays: config.network.relays.clone(),
        local_discovery: config.network.local_discovery,
        port: config.network.port,
        addresses: config.network.addresses.clone(),
    }
}
