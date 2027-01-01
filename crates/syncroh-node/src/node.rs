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
mod dispatch;
mod error;
mod events;
mod fetches;
mod folder;
mod locator;
mod open;
mod pause;
mod peers;
mod proposals;
mod reuse;
mod rotation;
mod run;
mod scans;
mod snapshot;
mod state_dir;
mod status;
mod sync;
mod upgrade;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use iroh::endpoint::Endpoint;
use iroh::{EndpointAddr, EndpointId, SecretKey};
use syncroh_core::crypto::{Fingerprint, SigningKey};
use syncroh_core::index::IndexEntry;
use syncroh_core::log::{Entry, EntryBody, Log, THRESHOLD_VERSION};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::Event;
use syncroh_core::spec::ClusterSpec;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::config::{self, Config, ConfigError, ConfigFile, FolderConfig, NetworkSettings};
use crate::keys::{KeyBackend, Keychain};
use crate::pairing::{INVITE_LIFETIME, Pairing};
use crate::protocol::Version;
use crate::scan::WatchSettings;
use crate::storage::{TrashEntry, TrashId};
use crate::store::Store;
use crate::transport::{
    BindEndpointError, ClusterIdentity, NetworkConfig, Transport, bind_endpoint, blocking,
};

pub use admin::AdminPlan;
use control::Control;
pub use error::NodeError;
pub(crate) use events::CHANNEL_CAPACITY as EVENT_CAPACITY;
pub use proposals::ApplyOutcome;
pub use rotation::RotationPlan;
use run::Engine;
pub use snapshot::SnapshotPlan;
pub use state_dir::create_state_dir;
pub use status::{Detail, FolderState, FolderStatus, NodeStatus, NotStored, PeerStatus};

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
    /// device's routing key and must use the syncroh provider, QUIC limits and ALPNs (see
    /// `transport::bind_endpoint`).
    pub bind: Option<EndpointBinder>,
    pub watch: WatchSettings,
    /// The directory every folder is below and stored relative to, for an app whose
    /// directories move (iOS); without it folder paths are absolute.
    pub folder_base: Option<PathBuf>,
    /// The OS keychain for `key_backend = "auto"` and `"keychain"`; none by default, so tests
    /// and embedders never touch the user's keychain. The daemon passes the platform's.
    pub keychain: Arc<Keychain>,
    /// How long an invite stays open; [`INVITE_LIFETIME`] unless a test shortens it.
    pub invite_lifetime: std::time::Duration,
    /// The newest protocol version the node speaks; [`Version::CURRENT`] unless a test stands
    /// in for a device from before it ([`Transport::set_newest_protocol`]).
    pub newest_protocol: Version,
}

impl NodeOptions {
    pub fn new(config_path: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> NodeOptions {
        NodeOptions {
            config_path: config_path.into(),
            state_dir: state_dir.into(),
            bind: None,
            watch: WatchSettings::default(),
            folder_base: None,
            keychain: Arc::new(Keychain::none()),
            invite_lifetime: INVITE_LIFETIME,
            newest_protocol: Version::CURRENT,
        }
    }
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
    config_file: ConfigFile,
    store: Arc<Store>,
    transport: Transport,
    key: Arc<SigningKey>,
    device: Fingerprint,
    /// Changes only when `store_key_in_keychain` moves the key, which holds the lock.
    key_backend: Mutex<KeyBackend>,
    state_dir: PathBuf,
    keychain: Arc<Keychain>,
    /// The device name from the config the node started with; a reload keeps it.
    name: String,
    /// `[network]` as the node started with it, for invites' temporary endpoints.
    network: NetworkSettings,
    pairing: Pairing,
    /// Serializes cluster applies, each of which extends the stored log.
    applying: Mutex<()>,
    /// Serializes config edits with the reload that follows, so no edit is lost.
    editing: Mutex<()>,
    events: broadcast::Sender<crate::api::Event>,
    /// The web UI's sign-in state; [`crate::ui::start`] serves it.
    ui: Arc<crate::ui::UiState>,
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
    /// with a log from the pinned root that lists it (headless enrollment, decision 26). A
    /// config that pins no root starts in no cluster, and can only join one (`pairing`).
    pub async fn start(options: NodeOptions) -> Result<Node, NodeError> {
        let NodeOptions {
            config_path,
            state_dir,
            bind,
            watch,
            folder_base,
            keychain,
            invite_lifetime,
            newest_protocol,
        } = options;
        let config_file = ConfigFile::new(config_path, folder_base);
        let (config, store, keys) = {
            let (file, dir, chain) = (config_file.clone(), state_dir.clone(), keychain.clone());
            blocking(move || state_dir::open_state(&file, &dir, &chain)).await?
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
        let cluster = config
            .cluster_root
            .zip(cluster_id)
            .map(|(root, id)| ClusterIdentity { root, id });
        let name = config.device.name.clone();
        let network = config.network.clone();
        let ui = Arc::new(crate::ui::UiState::new(config.ui.clone()));
        let locator = locator::Locator::default();
        let (transport, events) = {
            let (store, identity, content) = (store.clone(), keys.signing_key()?, locator.lookup());
            let endpoint = endpoint.clone();
            blocking(move || {
                Transport::awaiting_enrollment(endpoint, identity, cluster, store, content)
            })
            .await?
        };
        if newest_protocol != Version::CURRENT {
            transport.set_newest_protocol(newest_protocol);
        }
        let paused = {
            let store = store.clone();
            blocking(move || store.paused()).await?
        };
        let (control, control_rx) = mpsc::unbounded_channel();
        let (events_sender, _) = broadcast::channel(EVENT_CAPACITY);
        let engine = Engine::new(run::EngineParts {
            store: store.clone(),
            transport: transport.clone(),
            key: key.clone(),
            backend: keys.backend(),
            config,
            watch,
            locator,
            events: events_sender.clone(),
            paused,
        })
        .await;
        let task = tokio::spawn(engine.run(control_rx, events));
        Ok(Node {
            control,
            task,
            config_file,
            store,
            transport,
            key,
            device,
            key_backend: Mutex::new(keys.backend()),
            state_dir,
            keychain,
            name,
            network,
            pairing: Pairing::new(invite_lifetime),
            applying: Mutex::new(()),
            editing: Mutex::new(()),
            events: events_sender,
            ui,
        })
    }

    /// Coarse change events from now on (M3 decision 9). A receiver more than
    /// [`EVENT_CAPACITY`] events behind gets `RecvError::Lagged` and should refetch.
    pub fn subscribe(&self) -> broadcast::Receiver<crate::api::Event> {
        self.events.subscribe()
    }

    pub fn device(&self) -> Fingerprint {
        self.device
    }

    /// Records the key backend this node started with, for the daemon to call once it is
    /// ready: a key file moved into the TPM counts as moved only from then on (decision 17),
    /// so a sealed start that fails earlier can still go back to the key file.
    pub async fn confirm_key_backend(&self) -> Result<(), NodeError> {
        let backend = *self.key_backend.lock().await;
        let (store, device) = (self.store.clone(), self.device);
        blocking(move || crate::keys::confirm_backend(&store, backend, device)).await?;
        Ok(())
    }

    /// Moves the device key from the state directory into the OS keychain (decision 16; see
    /// [`crate::keys::store_in_keychain`]), checked against the config the next start reads.
    /// Returns the keychain account.
    pub async fn store_key_in_keychain(&self) -> Result<String, NodeError> {
        let mut backend = self.key_backend.lock().await;
        let (config_file, store, keychain, state_dir, device) = (
            self.config_file.clone(),
            self.store.clone(),
            self.keychain.clone(),
            self.state_dir.clone(),
            self.device,
        );
        let account = blocking(move || {
            let config = config_file.load()?;
            crate::keys::store_in_keychain(&state_dir, &config.device, &store, &keychain, device)
                .map_err(NodeError::from)
        })
        .await?;
        *backend = KeyBackend::Keychain;
        Ok(account)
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
        self.call(Control::SyncOnce).await?
    }

    pub async fn status(&self) -> Result<NodeStatus, NodeError> {
        let mut status: NodeStatus = self.call(Control::Status).await?;
        status.key_backend = *self.key_backend.lock().await;
        Ok(status)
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
        let file = self.config_file.clone();
        let config = blocking(move || file.load()).await?;
        self.call(|reply| Control::Reload(Box::new(config), reply))
            .await
    }

    /// Adds a folder to `syncroh.toml` (keeping its comments), creates its directory when
    /// missing, and starts it; starting makes the `.syncroh` marker of a folder without saved
    /// state (`open.rs`). Refused for a managed config.
    pub async fn add_folder(&self, folder: FolderConfig) -> Result<ReloadOutcome, NodeError> {
        let _editing = self.editing.lock().await;
        let file = self.config_file.clone();
        blocking(move || -> Result<(), NodeError> {
            // Validate the whole edit before anything is created on disk.
            let edit = config::prepare_add_folder(&file, &folder)?;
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
        let (file, id) = (self.config_file.clone(), id.to_owned());
        blocking(move || config::remove_folder(&file, &id)).await?;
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
        let (store, root) = (self.store.clone(), self.pinned_root());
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
        let key = self.key.clone();
        let build = move |log: &mut Log| -> Result<Vec<Entry>, NodeError> {
            let needed = if log.current_spec().approvals > 1 {
                spec.min_version.max(THRESHOLD_VERSION)
            } else {
                spec.min_version
            };
            rotation::gate_below(log, needed, gate)?;
            let body = if merge {
                log.spec_change(spec)
            } else {
                EntryBody::SpecUpdate { spec }
            };
            Ok(vec![log.append(body, &key)?])
        };
        let (mut entries, update) = self.transport.append_own(build).await?;
        self.notify_log_update(update);
        let entry = entries.pop().expect("build returns the appended entry");
        Ok(entry)
    }

    /// Tells the event loop when an own log change altered the spec, or sends `Event::Cluster`
    /// directly when only heads or the freeze state changed (rotations, snapshots, merges).
    pub(super) fn notify_log_update(&self, update: crate::transport::LogUpdate) {
        if update.spec_changed {
            let spec = self.transport.spec();
            let _ = self.control.send(Control::SpecApplied(Box::new(spec)));
        } else if update.heads_changed || update.refused_changed {
            let _ = self.events.send(crate::api::Event::Cluster);
        }
    }

    /// Finishes running steps, saves every folder's state, closes the endpoint and waits
    /// briefly for session and background tasks to let go of the transport and store.
    pub async fn stop(mut self) -> Result<(), NodeError> {
        self.pairing.close_all().await;
        let (reply, done) = oneshot::channel();
        if self.control.send(Control::Stop(reply)).is_ok() {
            let _ = done.await;
        }
        let _ = (&mut self.task).await;
        self.transport.endpoint().close().await;
        let deadline = tokio::time::Instant::now() + STOP_RELEASE_LIMIT;
        self.transport.wait_released(STOP_RELEASE_LIMIT).await;
        // `Node` holds one reference to `self.store` and `self.transport`'s unique `Shared`
        // holds the second; wait until detached blocking tasks have dropped their clones too.
        crate::sync_util::wait_until_released(&self.store, 2, deadline, "store").await;
        Ok(())
    }

    pub(crate) fn transport(&self) -> &Transport {
        &self.transport
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.key
    }

    pub(crate) fn pairing(&self) -> &Pairing {
        &self.pairing
    }

    pub(crate) fn ui(&self) -> &Arc<crate::ui::UiState> {
        &self.ui
    }

    pub(crate) fn network(&self) -> &NetworkSettings {
        &self.network
    }

    /// How many streams send content to other devices now.
    pub fn serving(&self) -> tokio::sync::watch::Receiver<usize> {
        self.transport.watch_serving()
    }

    pub(crate) fn config_file(&self) -> &ConfigFile {
        &self.config_file
    }

    /// Held across a config edit and what follows from it, as for folder changes.
    pub(crate) async fn lock_config(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.editing.lock().await
    }

    /// Tells the event loop the device pinned `cluster` and should dial `inviter` to be
    /// enrolled (`pairing`).
    pub(crate) fn joined(&self, cluster: ClusterIdentity, inviter: EndpointAddr) {
        let _ = self
            .control
            .send(Control::Joined(cluster, Box::new(inviter)));
    }

    /// Whether the device pins a cluster root; one that does not can only join a cluster.
    pub fn in_cluster(&self) -> bool {
        self.transport.cluster().is_some()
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
