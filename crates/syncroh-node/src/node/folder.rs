// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder's run: its planner, storage handle, ignore rules, watcher, hash cache, saved
//! state, and the work in flight that decides whether it is idle.
//!
//! Starting a folder restores its planner from the index store. A folder state from an older
//! store epoch (after a store roll-back) is an index reset: the planner starts empty and gets
//! [`Event::IndexReset`] with the store epoch. The store has one epoch for the whole device,
//! so every folder with a saved state is stale at once, and a `RaiseEpoch` in one folder
//! resets the others (`commands.rs`) onto a store epoch above every folder's. A folder that
//! compacted its history (M2 decision 2) signs in an epoch above the store's until then. A
//! reset keeps a persisted clone stop: the folder stays paused (decision 30).
//!
//! Stopping a folder (removed from the config, or restarted with new settings) first lets its
//! disk steps in flight finish, as a node stop does, then saves its state and unregisters it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{BlockRequest, Event, PauseReason, Planner, ScanScope, StatusEvent};
use tokio::task::JoinHandle;
use tracing::warn;

use super::open::Opened;
use super::run::{Engine, Internal, RescanKind, now};
use super::scans::KnownMap;
use super::{Detail, FolderState, FolderStatus};
use crate::config::FolderConfig;
use crate::scan::{FolderWatcher, IgnoreRules};
use crate::storage::{FolderHandle, TrashContents};
use crate::transport::blocking;

const MAX_REPORTS: usize = 100;

/// Content requested with `Command::RequestBlocks`.
pub(super) struct Fetch {
    /// Numbers the fetch, so the result of one that was cancelled (and maybe requested again
    /// since) is told apart from the current one's.
    pub(super) id: u64,
    /// Every path the planner asked this content for; each gets `ApplyFailed` when no
    /// member holds it.
    pub(super) paths: Vec<NfcPath>,
    pub(super) request: BlockRequest,
    pub(super) running: bool,
    /// The running attempt, aborted when the fetch is cancelled.
    pub(super) task: Option<tokio::task::AbortHandle>,
    /// Hands the running network attempt more peers' sessions, and which session of each
    /// peer it was given.
    pub(super) joining: Option<tokio::sync::mpsc::UnboundedSender<crate::transfer::Source>>,
    pub(super) working: BTreeMap<syncroh_core::crypto::Fingerprint, u64>,
    /// Failed attempts since the fetch began or a peer last connected.
    pub(super) failures: u32,
    /// Attempts started, which number the entries of `asked`.
    pub(super) attempts: u64,
    /// The attempt that last asked each peer, so retries go to the peer asked longest ago.
    pub(super) asked: BTreeMap<syncroh_core::crypto::Fingerprint, u64>,
    /// No attempt before this; set after a failure, cleared when a peer connects.
    pub(super) retry_at: Option<tokio::time::Instant>,
    /// Peers that answered they do not hold the content. A fetch every connected member
    /// answered so waits for a new batch for its path or a peer not in this set.
    pub(super) not_found: BTreeSet<syncroh_core::crypto::Fingerprint>,
    /// Peers that said they hold a part since the last attempt started, whatever they answered
    /// it.
    pub(super) heard: BTreeSet<syncroh_core::crypto::Fingerprint>,
}

impl Fetch {
    /// Whether some connected member may still have the content.
    pub(super) fn has_candidate(&self, members: &[syncroh_core::crypto::Fingerprint]) -> bool {
        members.iter().any(|peer| !self.not_found.contains(peer))
    }
}

/// After this many failed attempts a fetch no longer holds the folder busy, so `sync_once`
/// stops waiting for it; it keeps retrying, with a growing pause, while a connected member
/// may hold the content.
pub(super) const MAX_FETCH_ATTEMPTS: u32 = 5;

/// Batch requests to peers since the planner asked; answered with `Event::PullDone`.
pub(super) struct PullRound {
    /// Numbered per folder, so `sync_once` can tell which rounds finished.
    pub(super) id: u64,
    pub(super) waiting: BTreeSet<syncroh_core::crypto::Fingerprint>,
    /// Peers whose request was asked for again while it was being answered; each gets one
    /// more request after its `BatchesDone`, and the round waits for that answer.
    pub(super) again: BTreeSet<syncroh_core::crypto::Fingerprint>,
    pub(super) answered: usize,
}

/// A task aborted when dropped, such as the hourly rescan of a folder without a watcher.
pub(super) struct TimerTask(JoinHandle<()>);

impl Drop for TimerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct FolderRuntime {
    pub(super) config: FolderConfig,
    pub(super) generation: u64,
    pub(super) handle: Option<FolderHandle>,
    /// The root with symlinks resolved, once open; no other folder may nest with it.
    pub(super) canonical: Option<PathBuf>,
    pub(super) planner: Option<Planner>,
    pub(super) rules: Option<IgnoreRules>,
    pub(super) known: KnownMap,
    watcher: Option<FolderWatcher>,
    /// Hourly full scans when the watcher is off or could not start.
    rescan_timer: Option<TimerTask>,
    pub(super) scan_running: bool,
    pub(super) scan_queue: Vec<ScanScope>,
    /// Scan requests are numbered: the last one made, the last one the running scan covers,
    /// the last one a finished scan covered, and the last one the planner or `sync_once`
    /// made (watcher and retry requests are not required for `sync_once`).
    pub(super) scan_requested: u64,
    pub(super) scan_running_upto: u64,
    /// The planner's stamp when the running scan started (`Planner::scan_started`).
    pub(super) scan_started: Option<u64>,
    pub(super) scan_done: u64,
    pub(super) scan_required: u64,
    /// The last pull round started and finished, by id.
    pub(super) rounds_started: u64,
    pub(super) rounds_finished: u64,
    /// Set while the folder stops: it takes no new work and goes once its steps finish, then
    /// starts again with the inner config if there is one.
    pub(super) retiring: Option<Option<FolderConfig>>,
    /// Rescans of unhashed files that are waiting to run.
    pub(super) delayed_rescans: usize,
    /// Tries in a row that found each path changing while hashed (`scans.rs`).
    pub(super) unhashed_tries: BTreeMap<NfcPath, u32>,
    /// Disk steps in flight, by path.
    pub(super) steps: BTreeSet<NfcPath>,
    pub(super) fetches: BTreeMap<[u8; 32], Fetch>,
    /// What the trash holds, for whole-file reuse (`reuse.rs`).
    pub(super) trash_contents: Arc<Mutex<TrashContents>>,
    /// Replace steps in flight that copy each fetched content from `.syncroh/tmp`.
    pub(super) content_steps: BTreeMap<[u8; 32], usize>,
    pub(super) round: Option<PullRound>,
    pub(super) dirty: bool,
    pub(super) pause: Option<PauseReason>,
    /// Not opened, because the whole device is paused (`pause.rs`).
    device_paused: bool,
    pub(super) identity_mismatch: bool,
    pub(super) error: Option<String>,
    pub(super) conflicts: Vec<NfcPath>,
    pub(super) not_scanned: BTreeSet<NfcPath>,
    /// `not_scanned` before the full scan being handled, so only new paths are reported.
    pub(super) not_scanned_before: BTreeSet<NfcPath>,
    pub(super) reports: VecDeque<StatusEvent>,
    /// The acknowledgement this run last sent (`acks.rs`).
    pub(super) ack_sent: Option<super::acks::AckSent>,
    pub(super) acks_fed: Option<super::acks::AcksFed>,
}

impl FolderRuntime {
    fn new(config: FolderConfig, generation: u64) -> FolderRuntime {
        FolderRuntime {
            config,
            generation,
            handle: None,
            canonical: None,
            planner: None,
            rules: None,
            known: KnownMap::default(),
            watcher: None,
            rescan_timer: None,
            scan_running: false,
            scan_queue: Vec::new(),
            scan_requested: 0,
            scan_running_upto: 0,
            scan_started: None,
            scan_done: 0,
            scan_required: 0,
            rounds_started: 0,
            rounds_finished: 0,
            retiring: None,
            delayed_rescans: 0,
            unhashed_tries: BTreeMap::new(),
            steps: BTreeSet::new(),
            fetches: BTreeMap::new(),
            trash_contents: Arc::default(),
            content_steps: BTreeMap::new(),
            round: None,
            dirty: false,
            pause: None,
            device_paused: false,
            identity_mismatch: false,
            error: None,
            conflicts: Vec::new(),
            not_scanned: BTreeSet::new(),
            not_scanned_before: BTreeSet::new(),
            reports: VecDeque::new(),
            ack_sent: None,
            acks_fed: None,
        }
    }

    pub(super) fn state(&self) -> FolderState {
        if self.device_paused {
            return FolderState::DevicePaused;
        }
        if let Some(error) = &self.error {
            return FolderState::Failed(error.clone());
        }
        if self.identity_mismatch {
            return FolderState::IdentityMismatch;
        }
        match self.pause {
            Some(reason) => FolderState::Paused(reason),
            None => FolderState::Running,
        }
    }

    pub(super) fn root(&self) -> PathBuf {
        self.config.path.clone()
    }

    pub(super) fn stop_watching(&mut self) {
        self.watcher = None;
        self.rescan_timer = None;
    }

    /// Whether new scans, steps, fetches and pulls may start.
    pub(super) fn takes_work(&self) -> bool {
        self.planner.is_some() && self.retiring.is_none()
    }

    pub(super) fn clear_guard_pause(&mut self) {
        if matches!(self.pause, Some(PauseReason::DeleteGuard(_))) {
            self.pause = None;
        }
    }

    /// Removes the fetch of `content` when `id` is the current one, and says whether it was:
    /// only that fetch's result may answer the planner with `BlocksReady`. The result of a
    /// fetch cancelled since (`Command::CancelFetch` removes it), even one requested again
    /// under a new id, never does (the contract of `Command::CancelFetch`).
    pub(super) fn finish_fetch(&mut self, content: &[u8; 32], id: u64) -> bool {
        if !self
            .fetches
            .get(content)
            .is_some_and(|fetch| fetch.id == id)
        {
            return false;
        }
        self.fetches.remove(content);
        true
    }

    pub(super) fn record(&mut self, event: StatusEvent) {
        if self.reports.len() == MAX_REPORTS {
            self.reports.pop_front();
        }
        self.reports.push_back(event);
    }

    /// A fetch holds the folder busy while it runs, or while it has failed fewer than
    /// [`MAX_FETCH_ATTEMPTS`] times and a reachable member (`members`: connected, or handing
    /// over to a new session) may hold the content.
    pub(super) fn fetch_busy(fetch: &Fetch, members: &[syncroh_core::crypto::Fingerprint]) -> bool {
        fetch.running || (fetch.failures < MAX_FETCH_ATTEMPTS && fetch.has_candidate(members))
    }

    /// Local deletes wait for the delete guard to judge them (M3 decision 22).
    pub(super) fn deletes_gathered(&self) -> bool {
        self.planner.as_ref().and_then(Planner::wake_at).is_some()
    }

    pub(super) fn is_idle(&self, members: &[syncroh_core::crypto::Fingerprint]) -> bool {
        !self.deletes_gathered()
            && !self.scan_running
            && self.scan_queue.is_empty()
            && self.delayed_rescans == 0
            && self.steps.is_empty()
            && self.round.is_none()
            && !self
                .fetches
                .values()
                .any(|fetch| Self::fetch_busy(fetch, members))
    }

    pub(super) fn status(&self, members: &[syncroh_core::crypto::Fingerprint]) -> FolderStatus {
        FolderStatus {
            id: self.config.id.clone(),
            path: self.root(),
            state: self.state(),
            busy: !self.is_idle(members),
            pending_fetches: self.fetches.len(),
            conflicts: self.conflicts.clone(),
            not_scanned: self.not_scanned.iter().cloned().collect(),
            reports: self.reports.iter().cloned().collect(),
            held_deletes: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.held_deletes()))
                .unwrap_or_default(),
            unsent: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.unsent()))
                .unwrap_or_default(),
            waiting_scan: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.waiting_scan()))
                .unwrap_or_default(),
            out_of_sync: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.out_of_sync()))
                .unwrap_or_default(),
            compaction_waits: self
                .planner
                .as_ref()
                .map(|planner| planner.compaction_waits())
                .unwrap_or_default(),
            absent: self
                .planner
                .as_ref()
                .map(|planner| planner.absent_members())
                .unwrap_or_default(),
        }
    }
}

impl Engine {
    /// Queues [`Event::Tick`] for every folder whose planner wants one now
    /// ([`Planner::tick_due`]), so local deletes it gathered are judged once due; called from
    /// the event loop's one-second tick. Checked every second rather than timed to
    /// [`Planner::wake_at`], because a wall clock set back restarts the gathering. Only due
    /// ticks are sent: each marks the folder to be saved.
    pub(super) fn wake_planners(&mut self) {
        let now = now();
        for (id, runtime) in &self.folders {
            let due = runtime
                .planner
                .as_ref()
                .is_some_and(|planner| planner.tick_due(now));
            if due {
                self.pending.push_back((id.clone(), Event::Tick));
            }
        }
    }

    /// Opens the folder, restores its planner and starts its watcher. A folder that cannot
    /// start is kept with its error or pause in the status, and so is every folder while the
    /// device is paused.
    pub(super) async fn start_folder(&mut self, config: FolderConfig) {
        let id = config.id.clone();
        let generation = self.next_generation();
        let mut runtime = FolderRuntime::new(config.clone(), generation);
        if self.paused {
            runtime.device_paused = true;
            self.folders.insert(id.clone(), runtime);
            self.events.folder(&id);
            return;
        }
        let commands = match self.open_folder(&config, &mut runtime).await {
            Ok(commands) => commands,
            Err(Opened::Paused(reason)) => {
                warn!(folder = id, ?reason, "folder paused");
                runtime.pause = Some(reason);
                Vec::new()
            }
            Err(Opened::IdentityMismatch) => {
                warn!(
                    folder = id,
                    "the folder's directory is not bound to it; the folder stays stopped"
                );
                runtime.identity_mismatch = true;
                Vec::new()
            }
            Err(Opened::Failed(message)) => {
                warn!(folder = id, message, "folder failed to start");
                runtime.error = Some(message);
                Vec::new()
            }
        };
        if let Some(handle) = &runtime.handle {
            self.transport.add_folder(&id, handle.clone());
            let watch = self.watch;
            match watch
                .watcher
                .then(|| FolderWatcher::start(handle.root(), watch))
            {
                None => runtime.rescan_timer = Some(self.hourly_rescans(&id, generation)),
                Some(Ok((watcher, mut scopes))) => {
                    runtime.watcher = Some(watcher);
                    let (internal, folder) = (self.internal.clone(), id.clone());
                    tokio::spawn(async move {
                        while let Some(scope) = scopes.recv().await {
                            let rescan = Internal::Rescan {
                                folder: folder.clone(),
                                generation,
                                scope,
                                kind: RescanKind::Background,
                            };
                            if internal.send(rescan).is_err() {
                                break;
                            }
                        }
                    });
                }
                Some(Err(error)) => {
                    warn!(folder = id, %error, "watching failed; changes are seen by hourly scans");
                    runtime.rescan_timer = Some(self.hourly_rescans(&id, generation));
                }
            }
        }
        if let Some(planner) = &runtime.planner {
            self.locator.set(&id, planner);
        }
        self.folders.insert(id.clone(), runtime);
        self.events.folder(&id);
        self.execute(&id, commands).await;
        self.start_pull(&id, None);
    }

    /// Full scans every [`crate::scan::WatchSettings::full_rescan_every`], for a folder whose
    /// watcher, which normally sends them, is off or could not start.
    fn hourly_rescans(&self, folder: &str, generation: u64) -> TimerTask {
        let (internal, folder, every) = (
            self.internal.clone(),
            folder.to_owned(),
            self.watch.full_rescan_every,
        );
        TimerTask(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + every;
            let mut interval = tokio::time::interval_at(start, every);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let rescan = Internal::Rescan {
                    folder: folder.clone(),
                    generation,
                    scope: ScanScope::Full,
                    kind: RescanKind::Background,
                };
                if internal.send(rescan).is_err() {
                    break;
                }
            }
        }))
    }

    /// Stops the folder once its disk steps in flight finish, then starts it again with
    /// `restart` if given. Its files, saved state and batches stay.
    pub(super) async fn retire_folder(&mut self, id: &str, restart: Option<FolderConfig>) {
        let Some(runtime) = self.folders.get_mut(id) else {
            if let Some(config) = restart {
                self.start_folder(config).await;
            }
            return;
        };
        runtime.retiring = Some(restart);
        runtime.stop_watching();
        runtime.scan_queue.clear();
        runtime.fetches.clear();
        self.locator.clear_fetching(id);
        self.finish_retiring().await;
    }

    /// Removes every retiring folder whose steps have finished, saving its state first, and
    /// starts the ones being restarted.
    pub(super) async fn finish_retiring(&mut self) {
        let done: Vec<String> = self
            .folders
            .iter()
            .filter(|(_, runtime)| runtime.retiring.is_some() && runtime.steps.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        for id in done {
            if let Some(runtime) = self.folders.get_mut(&id) {
                runtime.dirty = true;
            }
            self.save_folder(&id).await;
            self.transport.remove_folder(&id);
            self.locator.remove(&id);
            self.peers.forget_folder(&id);
            let restart = self
                .folders
                .remove(&id)
                .and_then(|runtime| runtime.retiring.flatten());
            self.events.folder_removed(&id);
            if let Some(config) = restart {
                self.start_folder(config).await;
            }
        }
    }

    /// New ignore patterns or trash days for a running folder; false when it must restart.
    pub(super) fn update_in_place(&mut self, config: FolderConfig) -> bool {
        let Some(runtime) = self.folders.get_mut(&config.id) else {
            return false;
        };
        if !runtime.takes_work() {
            return false;
        }
        let Ok(rules) = IgnoreRules::new(&config.ignore) else {
            return false;
        };
        let ignore_changed = runtime.config.ignore != config.ignore;
        runtime.config = config.clone();
        if ignore_changed {
            let matcher = rules.matcher();
            runtime.rules = Some(rules);
            self.pending
                .push_back((config.id, Event::IgnoreChanged(matcher)));
        }
        true
    }

    /// Saves every folder changed since its last save.
    pub(super) async fn save_dirty(&mut self) {
        let dirty: Vec<String> = self
            .folders
            .iter()
            .filter(|(_, runtime)| runtime.dirty)
            .map(|(id, _)| id.clone())
            .collect();
        for id in dirty {
            self.save_folder(&id).await;
        }
    }

    /// Saves the folder's planner state and refreshes its content locator.
    pub(super) async fn save_folder(&mut self, id: &str) {
        let Some(runtime) = self.folders.get_mut(id) else {
            return;
        };
        runtime.dirty = false;
        let Some(planner) = &runtime.planner else {
            return;
        };
        let state = planner.state();
        self.locator.set(id, planner);
        let (store, folder) = (self.store.clone(), id.to_owned());
        if let Err(error) = blocking(move || store.save_folder_state(&folder, &state)).await {
            warn!(folder = id, %error, "saving the folder state failed");
            if let Some(runtime) = self.folders.get_mut(id) {
                runtime.dirty = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetch(id: u64, content: [u8; 32]) -> Fetch {
        Fetch {
            id,
            paths: vec![NfcPath::parse("a.txt").unwrap()],
            request: BlockRequest {
                path: NfcPath::parse("a.txt").unwrap(),
                content,
                size: 1,
            },
            running: true,
            task: None,
            joining: None,
            working: BTreeMap::new(),
            failures: 0,
            attempts: 1,
            asked: BTreeMap::new(),
            heard: BTreeSet::new(),
            retry_at: None,
            not_found: BTreeSet::new(),
        }
    }

    /// A cancelled fetch's result never answers the planner, also when the same content was
    /// requested again after the cancel; the new request's own result does.
    #[test]
    fn only_the_current_fetch_answers_the_planner() {
        let content = [7; 32];
        let mut runtime = FolderRuntime::new(FolderConfig::new("photos", "/photos"), 1);
        runtime.fetches.insert(content, fetch(1, content));
        runtime.fetches.remove(&content);
        assert!(!runtime.finish_fetch(&content, 1));

        runtime.fetches.insert(content, fetch(1, content));
        runtime.fetches.remove(&content);
        runtime.fetches.insert(content, fetch(2, content));
        assert!(!runtime.finish_fetch(&content, 1));
        assert!(runtime.fetches.contains_key(&content));
        assert!(runtime.finish_fetch(&content, 2));
        assert!(runtime.fetches.is_empty());
    }
}
