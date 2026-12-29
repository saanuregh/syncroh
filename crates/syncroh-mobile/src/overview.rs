// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine's overview as records for Kotlin and Swift, and the task that keeps the app's
//! listener up to date.

use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use syncroh_node::Node;
use syncroh_node::api::{self, Command, Reply};
use syncroh_node::news::News;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::time::Instant;
use tracing::warn;

use crate::error::AppError;

/// The shortest time between two calls of a listener.
const LISTENER_GAP: Duration = Duration::from_millis(250);

/// Told how the device is doing.
#[uniffi::export(with_foreign)]
pub trait OverviewListener: Send + Sync {
    /// Called with the current overview after `start`, and again after every change of it, at
    /// most about 4 times a second. Calls come one at a time from a background thread; switch
    /// to the main thread before touching the screen.
    fn changed(&self, overview: Overview);

    /// Something new waits for the user: show a notification with this title and text. Each need
    /// is told once. Take the notification away once `Overview.needs` is empty.
    fn needs_you(&self, title: String, text: String);

    /// Whether files are looked at, received or sent now. Keep the processor awake meanwhile;
    /// pauses of a few seconds are normal.
    fn busy(&self, busy: bool);
}

/// Everything the home screen, a notification or a tile shows. The texts are ready to show.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Overview {
    /// This device's name.
    pub device: String,
    /// The worst that is true of the whole device.
    pub state: SyncState,
    /// Whether the user paused syncing on this device.
    pub paused: bool,
    /// The other devices in the cluster, and how many of them are connected.
    pub others: u32,
    pub others_online: u32,
    pub folders: Vec<FolderOverview>,
    /// Folders the cluster shares with this device that it has not added, by id.
    pub offered: Vec<String>,
    /// What waits for the user, worst first.
    pub needs: Vec<Need>,
}

/// A state in words.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SyncState {
    pub health: Health,
    /// A few words, such as `syncing · 12 files`.
    pub label: String,
    /// A longer explanation.
    pub detail: String,
}

/// A state for choosing a colour or an icon, worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Health {
    /// It failed and does not sync until someone fixes it.
    Failed,
    /// It was stopped for safety and does not sync until someone fixes it.
    Stopped,
    /// It waits for a decision of the user.
    NeedsYou,
    Paused,
    /// This device is in no cluster; show the join screen.
    NotInCluster,
    /// The device joined and waits for a member to bring it the cluster's log.
    WaitingToJoin,
    /// Files are still to be fetched.
    Fetching,
    /// Scanning, applying or pulling changes.
    Syncing,
    /// Synced as far as this device knows, with no other device connected.
    Offline,
    Synced,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FolderOverview {
    pub id: String,
    /// The folder's absolute path.
    pub path: String,
    pub state: SyncState,
}

/// Something that waits for the user, who settles it in the web UI (`SyncApp.webUiUrl`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Need {
    /// Stays the same while this need lasts, so that one need causes one notification.
    pub id: String,
    pub kind: NeedKind,
    /// The folder's id, `Cluster`, `Conflicts` or `Proposal`.
    pub subject: String,
    /// One or two sentences.
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NeedKind {
    /// Something about the whole cluster, such as conflicting changes to it.
    Cluster,
    /// A folder that stopped or failed.
    BrokenFolder,
    /// A folder with held deletes, out-of-sync paths or a missing marker.
    Folder,
    Conflicts,
    /// A change to the cluster this device may approve.
    Proposal,
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl From<api::Overview> for Overview {
    fn from(overview: api::Overview) -> Overview {
        let api::Overview {
            device,
            state,
            paused,
            others,
            others_online,
            folders,
            offered,
            needs,
        } = overview;
        Overview {
            device,
            state: state.into(),
            paused,
            others: count(others),
            others_online: count(others_online),
            folders: folders.into_iter().map(Into::into).collect(),
            offered,
            needs: needs.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<api::State> for SyncState {
    fn from(state: api::State) -> SyncState {
        let api::State {
            health,
            label,
            detail,
        } = state;
        SyncState {
            health: health.into(),
            label,
            detail,
        }
    }
}

impl From<api::Health> for Health {
    fn from(health: api::Health) -> Health {
        match health {
            api::Health::Failed => Health::Failed,
            api::Health::Stopped => Health::Stopped,
            api::Health::NeedsYou => Health::NeedsYou,
            api::Health::Paused => Health::Paused,
            api::Health::NotInCluster => Health::NotInCluster,
            api::Health::WaitingToJoin => Health::WaitingToJoin,
            api::Health::Fetching => Health::Fetching,
            api::Health::Syncing => Health::Syncing,
            api::Health::Offline => Health::Offline,
            api::Health::Synced => Health::Synced,
        }
    }
}

impl From<api::FolderOverview> for FolderOverview {
    fn from(folder: api::FolderOverview) -> FolderOverview {
        let api::FolderOverview { id, path, state } = folder;
        FolderOverview {
            id,
            path: path.display().to_string(),
            state: state.into(),
        }
    }
}

impl From<api::Need> for Need {
    fn from(need: api::Need) -> Need {
        let api::Need {
            id,
            kind,
            subject,
            text,
        } = need;
        Need {
            id,
            kind: kind.into(),
            subject,
            text,
        }
    }
}

impl From<api::NeedKind> for NeedKind {
    fn from(kind: api::NeedKind) -> NeedKind {
        match kind {
            api::NeedKind::Cluster => NeedKind::Cluster,
            api::NeedKind::BrokenFolder => NeedKind::BrokenFolder,
            api::NeedKind::Folder => NeedKind::Folder,
            api::NeedKind::Conflicts => NeedKind::Conflicts,
            api::NeedKind::Proposal => NeedKind::Proposal,
        }
    }
}

pub(crate) async fn fetch(node: &Arc<Node>) -> Result<Overview, AppError> {
    ask(node).await.map(Into::into)
}

async fn ask(node: &Arc<Node>) -> Result<api::Overview, AppError> {
    match api::handle(node, Command::Overview).await? {
        Reply::Overview(overview) => Ok(overview),
        other => Err(unexpected(&other)),
    }
}

pub(crate) fn unexpected(reply: &Reply) -> AppError {
    AppError::new(format!("the engine sent an unexpected answer: {reply:?}"))
}

/// What the user was told, for as long as the process lives: a phone starts and stops the engine
/// often, and the same need must not notify each time.
static NEWS: LazyLock<Mutex<News>> = LazyLock::new(Mutex::default);

/// Hands `listener` the overview now and after each change, until the node stops. Changes
/// inside [`LISTENER_GAP`] become one call; events the engine dropped because this task was
/// slow count as a change.
pub(crate) async fn announce(node: Arc<Node>, listener: Arc<dyn OverviewListener>) {
    let mut events = node.subscribe();
    let mut serving = node.serving();
    let mut shown = None;
    let mut told_busy = false;
    loop {
        let asked = ask(&node).await;
        let next = Instant::now() + LISTENER_GAP;
        match asked {
            Ok(overview) if shown.as_ref() == Some(&overview) => {}
            Ok(overview) => {
                shown = Some(overview.clone());
                let listener = listener.clone();
                // The app's code may block, or fail in a way UniFFI turns into a panic.
                let told = tokio::task::spawn_blocking(move || tell(&*listener, overview)).await;
                if let Err(error) = told {
                    warn!(%error, "the app's overview listener failed");
                }
            }
            Err(error) => warn!(%error, "reading the overview for the app"),
        }
        let syncing = shown.as_ref().is_some_and(|overview| {
            matches!(
                overview.state.health,
                api::Health::Fetching | api::Health::Syncing
            )
        });
        let busy = syncing || *serving.borrow_and_update() > 0;
        if busy != told_busy {
            told_busy = busy;
            let listener = listener.clone();
            let told = tokio::task::spawn_blocking(move || listener.busy(busy)).await;
            if let Err(error) = told {
                warn!(%error, "the app's overview listener failed");
            }
        }
        tokio::select! {
            event = events.recv() => match event {
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            changed = serving.changed() => if changed.is_err() {
                return;
            },
        }
        tokio::time::sleep_until(next).await;
        while !matches!(
            events.try_recv(),
            Err(TryRecvError::Empty | TryRecvError::Closed)
        ) {}
    }
}

fn tell(listener: &dyn OverviewListener, overview: api::Overview) {
    let note = NEWS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .next(&overview.needs, std::time::Instant::now());
    listener.changed(overview.into());
    if let Some(note) = note {
        listener.needs_you(note.title, note.body);
    }
}
