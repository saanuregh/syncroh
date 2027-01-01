// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`SyncApp`]: one running node for the app.
//!
//! The engine runs on this crate's own tokio runtime, since the threads that call in belong to the
//! app's screens and its system. Every public method is one task there, so giving up on a call
//! never leaves the engine half-way through it, and a panic becomes an [`AppError`].

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use syncroh_node::api::{self, Command, Overview, Reply, StateLock, lock_state_dir};
use syncroh_node::config::{ConfigFile, EmbeddedConfig, write_embedded_config};
use syncroh_node::keys::Keychain;
use syncroh_node::node::create_state_dir;
use syncroh_node::ui::UiServer;
use syncroh_node::{Node, NodeOptions};
use tokio::runtime::Runtime;
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::info;

use crate::error::AppError;
use crate::overview::{self, OverviewListener};
use crate::vault::{KeyVault, VaultStore};

const CONFIG_FILE_NAME: &str = "syncroh.toml";
/// How long `stop` lets a call that changes something finish. Short, because iOS ends an app
/// that is not done within seconds of leaving the screen.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// Shorter than the longest name allowed, so that it fits on a screen.
const MAX_SUGGESTED_NAME: usize = 32;
/// How long `stop` waits for the last users of the node, such as an open page of the web UI.
const RELEASE_LIMIT: Duration = Duration::from_secs(5);

/// How long `sync_once` tries to reach another device.
const REACH_LIMIT: Duration = Duration::from_secs(20);
/// Longer than another device takes to ask for a file it just heard of, or for its next one.
const QUIET: Duration = Duration::from_secs(5);

static RUNTIME: LazyLock<std::io::Result<Runtime>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .thread_name("syncroh")
        .enable_all()
        .build()
});

/// Where a `SyncApp` keeps its files, and how it runs on this phone.
#[derive(Clone, Debug)]
pub struct StartOptions {
    /// Names this device when it starts for the first time; later starts keep the first name.
    /// 1 to 64 characters of A-Z, a-z, 0-9, `.`, `_` and `-`.
    pub device_name: String,
    /// The absolute path of a directory for the settings, `syncroh.toml`. Private to the app;
    /// created if needed. It may be the same as `state_dir`.
    pub config_dir: PathBuf,
    /// The absolute path of a directory for the index of synced files. Private to the app, not
    /// in a backup, and not in a container shared with an extension; created if needed.
    pub state_dir: PathBuf,
    /// iOS: the app's Documents directory. Folders must then be below it and are stored
    /// relative to it, because iOS changes its absolute path when the app is updated. Android:
    /// nothing.
    pub folder_base: Option<PathBuf>,
    /// Whether to notice changed files at once. Off on iOS, where they are found when the app
    /// starts, once an hour and by [`SyncApp::sync_once`].
    pub watch_files: bool,
    /// Whether to look for devices on the local network by multicast. On iOS that needs an
    /// entitlement from Apple; on Android a held `MulticastLock` and, from API 37, the
    /// `ACCESS_LOCAL_NETWORK` permission. Without it devices still find each other.
    pub local_discovery: bool,
}

/// Turns what the phone calls itself, such as `Pixel 9 (Anna's)`, into a name that
/// [`StartOptions::device_name`] takes.
pub(crate) fn suggested_device_name(phone: &str) -> String {
    let words: Vec<&str> = phone
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let mut name = words.join("-").to_ascii_lowercase();
    name.truncate(MAX_SUGGESTED_NAME);
    let name = name.trim_end_matches('-');
    if name.is_empty() { "phone" } else { name }.to_owned()
}

/// How far joining a cluster got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinStep {
    /// This device joined and connects to the inviting device now. With
    /// `waiting_for_approvals` other admins must approve it first.
    Joined { waiting_for_approvals: bool },
    /// Nothing is saved yet. Show both fingerprints (`sha384:...`) and ask the user to compare
    /// `root` with the inviting device's screen, then call [`SyncApp::confirm_root`] within 2
    /// minutes.
    ConfirmRoot { root: String, inviter: String },
}

/// This phone as a syncing device. `start` runs it and `stop` ends it; in between it syncs on its
/// own. There is one at a time per state directory. Methods may be called from any thread. One that
/// is closed or let go of without `stop` stops itself, some time later.
pub struct SyncApp {
    device_name: String,
    folder_base: Option<PathBuf>,
    stopping: watch::Sender<bool>,
    /// Whether the node is gone with its lock and its files.
    released: watch::Sender<bool>,
    /// `None` once stopped. Calls hold it for reading while they use the node.
    running: Arc<RwLock<Option<Running>>>,
}

struct Running {
    node: Arc<Node>,
    ui: UiServer,
    announcer: JoinHandle<()>,
    lock: StateLock,
}

impl SyncApp {
    /// Starts syncing. The first start creates the settings and this device's key, which it
    /// gives to `vault`; a vault that cannot be read is an error and never makes a new device.
    /// On Android iroh reads the DNS servers through `ndk-context`, which the app sets first.
    ///
    /// Do not cancel this call: a `SyncApp` nobody receives stops itself, but until then
    /// another start is refused.
    pub async fn start(
        options: StartOptions,
        vault: Arc<dyn KeyVault>,
        listener: Arc<dyn OverviewListener>,
    ) -> Result<Arc<SyncApp>, AppError> {
        SyncApp::start_with(options, vault, listener, |_| {}).await
    }

    /// This device's name.
    pub fn device_name(&self) -> String {
        self.device_name.clone()
    }

    /// The current state. The listener given to `start` gets the same after every change.
    pub async fn overview(&self) -> Result<Overview, AppError> {
        self.call(
            STOP_GRACE,
            |node| async move { overview::fetch(&node).await },
        )
        .await
    }

    /// Joins a cluster with an invite made on another device: its link (`syncroh://...`, also what
    /// the QR code holds) or its 12 words. A link joins at once; words need
    /// [`SyncApp::confirm_root`].
    pub async fn join(&self, link_or_words: String) -> Result<JoinStep, AppError> {
        self.ask(Command::DeviceJoin { link_or_words }, join_step)
            .await
    }

    /// Confirms the `root` of a [`JoinStep::ConfirmRoot`], once the user compared it.
    pub async fn confirm_root(&self, root: String) -> Result<JoinStep, AppError> {
        self.ask(Command::DeviceJoinConfirm { root }, join_step)
            .await
    }

    /// Syncs the folder `id` into the directory `path`, which is created if needed. `path` is
    /// absolute, or relative to [`StartOptions::folder_base`] when there is one. Files already
    /// there are merged with the cluster's.
    pub async fn add_folder(&self, id: String, path: String) -> Result<(), AppError> {
        // The command wants an absolute path; joining keeps one that is. The node checks that it
        // is below the base.
        let path = match &self.folder_base {
            Some(base) => base.join(path),
            None => PathBuf::from(path),
        };
        let ignore = Vec::new();
        self.ask(Command::FolderAdd { id, path, ignore }, reloaded)
            .await
    }

    /// Stops syncing the folder `id` on this device. Its files stay here and everywhere else.
    pub async fn remove_folder(&self, id: String) -> Result<(), AppError> {
        self.ask(Command::FolderRemove { id }, reloaded).await
    }

    /// Pauses or continues syncing on this device; the choice outlives restarts. A paused
    /// device stays connected, so use `stop` to save data and battery.
    pub async fn set_paused(&self, paused: bool) -> Result<(), AppError> {
        self.ask(Command::SetPaused { paused }, |reply| match reply {
            Reply::Done => Ok(()),
            other => Err(overview::unexpected(&other)),
        })
        .await
    }

    /// Scans every folder, exchanges changes with every connected device, and returns when this
    /// device has theirs and has sent what they asked for. It takes as long as the files need;
    /// `stop` ends it early with [`AppError::Stopped`], and the next run goes on from there. It
    /// fails when no other device can be reached.
    pub async fn sync_once(&self) -> Result<(), AppError> {
        self.call(Duration::ZERO, |node| async move {
            wait_for_a_device(&node).await?;
            match api::handle(&node, Command::Sync).await? {
                Reply::Synced { .. } => {}
                other => return Err(overview::unexpected(&other)),
            }
            sent_all(&node).await;
            Ok(())
        })
        .await
    }

    /// Call it whenever the system reports another network, such as from Android's
    /// `ConnectivityManager` callbacks, so connections move to it at once. Harmless when
    /// nothing changed.
    pub async fn network_changed(&self) {
        let _ = self
            .call(STOP_GRACE, |node| async move {
                node.endpoint().network_change().await;
                Ok(())
            })
            .await;
    }

    /// A link that opens `page` of the web UI signed in, for a web view. It works once and within two
    /// minutes, so ask for a new one each time. Allow the web view only this address, and never
    /// log the link.
    pub async fn web_ui_url(&self, page: String) -> Result<String, AppError> {
        self.ask(Command::UiLogin { page }, |reply| match reply {
            Reply::UiLogin { url } => Ok(url),
            other => Err(overview::unexpected(&other)),
        })
        .await
    }

    /// Stops syncing, saves everything and releases every file and lock, so that the system may
    /// suspend the app and `start` works again. Usually well under a second. Stopping twice is
    /// fine; any other call afterwards fails with [`AppError::Stopped`].
    pub async fn stop(&self) -> Result<(), AppError> {
        self.stopping.send_replace(true);
        on_engine(stop(self.running.clone(), self.released.clone())).await
    }

    /// Waits until every file and lock is released, which a [`SyncApp::stop`] that failed leaves for
    /// later: a large file is put in place to the end.
    pub(crate) async fn released(&self) {
        let _ = self
            .released
            .subscribe()
            .wait_for(|released| *released)
            .await;
    }
}

impl SyncApp {
    /// [`SyncApp::start`] with node options that `adjust` changes, for tests.
    #[doc(hidden)]
    pub async fn start_with(
        options: StartOptions,
        vault: Arc<dyn KeyVault>,
        listener: Arc<dyn OverviewListener>,
        adjust: impl FnOnce(&mut NodeOptions) + Send + 'static,
    ) -> Result<Arc<SyncApp>, AppError> {
        let folder_base = options.folder_base.clone();
        on_engine(async move {
            let running = launch(options, vault, listener, adjust).await?;
            Ok(Arc::new(SyncApp {
                device_name: running.node.device_name().to_owned(),
                folder_base,
                stopping: watch::Sender::new(false),
                released: watch::Sender::new(false),
                running: Arc::new(RwLock::new(Some(running))),
            }))
        })
        .await
    }

    /// Sends `command` as the CLI would and reads its reply with `read`.
    async fn ask<T: Send + 'static>(
        &self,
        command: Command,
        read: impl FnOnce(Reply) -> Result<T, AppError> + Send + 'static,
    ) -> Result<T, AppError> {
        self.call(STOP_GRACE, |node| async move {
            read(api::handle(&node, command).await?)
        })
        .await
    }

    /// Runs `work` with the node. Once the app stops, `work` gets `grace` to finish.
    async fn call<T, F>(
        &self,
        grace: Duration,
        work: impl FnOnce(Arc<Node>) -> F + Send + 'static,
    ) -> Result<T, AppError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, AppError>> + Send,
    {
        let running = self.running.clone();
        let mut stopping = self.stopping.subscribe();
        on_engine(async move {
            let work = async {
                let running = running.read().await;
                let running = running.as_ref().ok_or(AppError::Stopped)?;
                work(running.node.clone()).await
            };
            let stopped = async {
                let _ = stopping.wait_for(|stopping| *stopping).await;
                tokio::time::sleep(grace).await;
            };
            tokio::select! {
                biased;
                done = work => done,
                () = stopped => Err(AppError::Stopped),
            }
        })
        .await
    }
}

impl Drop for SyncApp {
    fn drop(&mut self) {
        if *self.stopping.borrow() {
            return;
        }
        if let Ok(runtime) = &*RUNTIME {
            runtime.spawn(stop(self.running.clone(), self.released.clone()));
        }
    }
}

/// The engine's threads.
pub(crate) fn runtime() -> Result<&'static Runtime, AppError> {
    RUNTIME
        .as_ref()
        .map_err(|error| AppError::new(format!("starting the engine's threads: {error}")))
}

/// Runs `work` on the engine's runtime to its end, even if the caller gives up on it.
async fn on_engine<T: Send + 'static>(
    work: impl Future<Output = Result<T, AppError>> + Send + 'static,
) -> Result<T, AppError> {
    runtime()?
        .spawn(work)
        .await
        .unwrap_or_else(|error| Err(AppError::new(format!("syncroh failed: {error}"))))
}

async fn launch(
    options: StartOptions,
    vault: Arc<dyn KeyVault>,
    listener: Arc<dyn OverviewListener>,
    adjust: impl FnOnce(&mut NodeOptions),
) -> Result<Running, AppError> {
    let state_dir = options.state_dir;
    let config_path = options.config_dir.join(CONFIG_FILE_NAME);
    let folder_base = options.folder_base;
    let file = ConfigFile::new(&config_path, folder_base.clone());
    let settings = EmbeddedConfig {
        device_name: options.device_name,
        local_discovery: options.local_discovery,
    };
    let lock = {
        let state_dir = state_dir.clone();
        blocking(move || {
            create_state_dir(&state_dir).map_err(|error| AppError::from_error(&error))?;
            let lock = lock_state_dir(&state_dir).map_err(|error| AppError::from_error(&error))?;
            write_embedded_config(&file, &settings)
                .map_err(|error| AppError::from_error(&error))?;
            Ok(lock)
        })
        .await?
    };
    let mut node_options = NodeOptions::new(config_path, state_dir);
    node_options.keychain = Arc::new(Keychain::with_store(Arc::new(VaultStore(vault))));
    node_options.folder_base = folder_base;
    node_options.watch.watcher = options.watch_files;
    adjust(&mut node_options);
    let node = Node::start(node_options)
        .await
        .map_err(|error| AppError::from_error(&error))?;
    let node = Arc::new(node);
    let ui = syncroh_node::ui::start(&node).await;
    info!(device = %node.device(), endpoint = %node.endpoint_id(), "syncroh is running");
    let announcer = tokio::spawn(overview::announce(node.clone(), listener));
    Ok(Running {
        node,
        ui,
        announcer,
        lock,
    })
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(AppError::new(format!("syncroh failed: {error}"))))
}

/// Waits for the first connection after a start, which takes a few seconds.
async fn wait_for_a_device(node: &Arc<Node>) -> Result<(), AppError> {
    let deadline = Instant::now() + REACH_LIMIT;
    loop {
        let overview = overview::fetch(node).await?;
        if overview.others == 0 || overview.others_online > 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(AppError::new("no other device is online"));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Waits until no device has asked for content for [`QUIET`]: they fetch what this one changed
/// only after they heard of it.
async fn sent_all(node: &Node) {
    let mut serving = node.serving();
    loop {
        if serving.wait_for(|streams| *streams == 0).await.is_err() {
            return;
        }
        let asked = tokio::time::timeout(QUIET, serving.wait_for(|streams| *streams > 0)).await;
        if asked.is_err() {
            return;
        }
    }
}

/// Takes the node out once every call let go of it, and stops it. A second call waits for the
/// first and finds nothing.
async fn stop(
    running: Arc<RwLock<Option<Running>>>,
    released: watch::Sender<bool>,
) -> Result<(), AppError> {
    let mut running = running.write().await;
    let Some(Running {
        mut node,
        ui,
        announcer,
        lock,
    }) = running.take()
    else {
        return Ok(());
    };
    info!("stopping");
    announcer.abort();
    let _ = announcer.await;
    ui.stop().await;
    // The lock goes with the node: another start must wait until this one has really stopped.
    let finish = tokio::spawn(async move {
        let node = loop {
            match Arc::try_unwrap(node) {
                Ok(node) => break node,
                Err(shared) => node = shared,
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let stopped = node.stop().await;
        drop(lock);
        released.send_replace(true);
        stopped
    });
    match tokio::time::timeout(RELEASE_LIMIT, finish).await {
        Ok(Ok(stopped)) => stopped.map_err(|error| AppError::from_error(&error)),
        Ok(Err(error)) => Err(AppError::new(format!("syncroh failed: {error}"))),
        Err(_) => Err(AppError::new(
            "syncroh is still in use and stops once it is not",
        )),
    }
}

fn reloaded(reply: Reply) -> Result<(), AppError> {
    match reply {
        Reply::Reloaded(_) => Ok(()),
        other => Err(overview::unexpected(&other)),
    }
}

fn join_step(reply: Reply) -> Result<JoinStep, AppError> {
    match reply {
        Reply::Joined { proposal, .. } => Ok(JoinStep::Joined {
            waiting_for_approvals: proposal.is_some(),
        }),
        Reply::ConfirmRoot { root, inviter, .. } => Ok(JoinStep::ConfirmRoot { root, inviter }),
        other => Err(overview::unexpected(&other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_phone_name_becomes_a_device_name() {
        for (phone, name) in [
            ("Pixel 9 Pro", "pixel-9-pro"),
            ("Anna’s iPhone", "anna-s-iphone"),
            ("小米手机", "phone"),
            ("", "phone"),
            (
                "samsung galaxy s25 ultra 5g x-dual sim",
                "samsung-galaxy-s25-ultra-5g-x-du",
            ),
        ] {
            assert_eq!(suggested_device_name(phone), name);
        }
    }
}
