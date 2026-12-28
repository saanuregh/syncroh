// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The event loop: one task that owns every planner.
//!
//! Each turn takes one message (a [`Control`] call, a session event, or an [`Internal`]
//! result from a blocking or network task), feeds the planners, and drains the planner events
//! that handling queued. Between messages it checks whether `sync_once` callers can be
//! answered and whether a stop can finish. Dirty folder states are saved once a second, before
//! every `SendBatch` (with the batches), and when the loop stops; acknowledgements that are due
//! go out after the once-a-second save (`acks.rs`). Every [`PULL_EVERY`] each folder pulls from
//! every connected member.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use syncroh_core::crypto::{Fingerprint, SigningKey};
use syncroh_core::index::SignedBatch;
use syncroh_core::planner::{Command, Event, StatusEvent};
use syncroh_core::spec::EffectiveSpec;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use super::control::Control;
pub(super) use super::dispatch::{Internal, RescanKind};
use super::events::Events;
use super::folder::FolderRuntime;
use super::locator::Locator;
use super::peers::Peers;
use super::sync::SyncWaiter;
use crate::config::Config;
use crate::keys::KeyBackend;
use crate::scan::WatchSettings;
use crate::store::Store;
use crate::transport::{SessionEvent, Transport};

const SAVE_EVERY: Duration = Duration::from_secs(1);
const PURGE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// Every folder pulls from every connected member this often, a safety net for batches that
/// neither a push nor a relay brought: a relay skipped for a full queue, or batches another
/// device pulled, which it does not relay.
const PULL_EVERY: Duration = Duration::from_secs(5 * 60);
/// The first and the longest pause between rounds of enrollment dials.
const FIRST_ENROLL_REDIAL: Duration = Duration::from_secs(1);
const MAX_ENROLL_REDIAL: Duration = Duration::from_secs(60);

pub(super) struct EngineParts {
    pub(super) store: Arc<Store>,
    pub(super) transport: Transport,
    pub(super) key: Arc<SigningKey>,
    pub(super) backend: KeyBackend,
    pub(super) config: Config,
    pub(super) watch: WatchSettings,
    pub(super) locator: Locator,
    pub(super) events: tokio::sync::broadcast::Sender<crate::api::Event>,
    pub(super) paused: bool,
}

pub(super) struct Engine {
    pub(super) store: Arc<Store>,
    pub(super) transport: Transport,
    pub(super) key: Arc<SigningKey>,
    pub(super) me: Fingerprint,
    pub(super) backend: KeyBackend,
    pub(super) spec: EffectiveSpec,
    pub(super) config: Config,
    pub(super) watch: WatchSettings,
    pub(super) folders: BTreeMap<String, FolderRuntime>,
    pub(super) peers: Peers,
    pub(super) locator: Locator,
    pub(super) internal: mpsc::UnboundedSender<Internal>,
    internal_rx: Option<mpsc::UnboundedReceiver<Internal>>,
    /// Planner events queued while handling a message, fed before the next message.
    pub(super) pending: VecDeque<(String, Event)>,
    next_generation: u64,
    pub(super) sync_waiters: Vec<SyncWaiter>,
    /// False until the device holds a membership log; no folder runs before.
    pub(super) enrolled: bool,
    /// The user paused syncing on this device (`pause.rs`).
    pub(super) paused: bool,
    pub(super) stopping: Option<oneshot::Sender<()>>,
    /// When the next `RetryFetches` is due, if one is scheduled.
    pub(super) fetch_retry_at: Option<tokio::time::Instant>,
    /// The id of the last fetch started (`Fetch::id`).
    pub(super) last_fetch: u64,
    /// Network attempts started, which take turns among the peers (`fetches.rs`).
    pub(super) fetch_turn: usize,
    /// Orders the fetches that wait to start, differently on every device.
    pub(super) fetch_order: std::hash::RandomState,
    /// Limits the local copies running at once (`reuse.rs`).
    pub(super) local_fills: Arc<tokio::sync::Semaphore>,
    /// While unenrolled: the task dialing `[network.addresses]` to be enrolled.
    pub(super) enroll_dials: Option<JoinHandle<()>>,
    pub(super) events: Events,
}

/// The planners' clock: Unix time.
pub(super) fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

impl Engine {
    pub(super) async fn new(parts: EngineParts) -> Engine {
        let (internal, internal_rx) = mpsc::unbounded_channel();
        let spec = parts.transport.spec();
        let me = parts.key.public().fingerprint();
        let mut engine = Engine {
            store: parts.store,
            transport: parts.transport,
            key: parts.key,
            me,
            backend: parts.backend,
            spec,
            config: parts.config.clone(),
            watch: parts.watch,
            folders: BTreeMap::new(),
            peers: Peers::default(),
            locator: parts.locator,
            internal,
            internal_rx: Some(internal_rx),
            pending: VecDeque::new(),
            next_generation: 0,
            sync_waiters: Vec::new(),
            enrolled: false,
            paused: parts.paused,
            stopping: None,
            fetch_retry_at: None,
            last_fetch: 0,
            fetch_turn: 0,
            fetch_order: std::hash::RandomState::new(),
            local_fills: Arc::new(tokio::sync::Semaphore::new(super::reuse::MAX_LOCAL_FILLS)),
            enroll_dials: None,
            events: Events::new(parts.events),
        };
        engine.enrolled = engine.transport.is_enrolled();
        if !engine.enrolled {
            info!(device = %me, "no membership log yet; waiting for a member to enroll this device");
            return engine;
        }
        match engine.spec.devices.get(&me) {
            None => warn!(
                device = %me,
                "this device is not in the cluster spec yet; no peer will accept it"
            ),
            Some(entry) if entry.endpoint_id != *engine.transport.endpoint().id().as_bytes() => {
                warn!(
                    device = %me,
                    "the cluster spec lists another endpoint id for this device; peers will refuse it"
                );
            }
            Some(_) => {}
        }
        for folder in parts.config.folders {
            engine.start_folder(folder).await;
        }
        engine
    }

    pub(super) fn next_generation(&mut self) -> u64 {
        self.next_generation += 1;
        self.next_generation
    }

    pub(super) async fn run(
        mut self,
        mut control: mpsc::UnboundedReceiver<Control>,
        mut events: mpsc::Receiver<SessionEvent>,
    ) {
        let Some(mut internal) = self.internal_rx.take() else {
            return;
        };
        let accept = self.spawn_accept();
        self.enroll_dials = self.spawn_enroll_dials();
        self.dial_missing();
        let mut save = tokio::time::interval(SAVE_EVERY);
        save.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut purge = tokio::time::interval(PURGE_EVERY);
        purge.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pull =
            tokio::time::interval_at(tokio::time::Instant::now() + PULL_EVERY, PULL_EVERY);
        pull.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut control_open = true;
        loop {
            self.drain_pending().await;
            self.finish_retiring().await;
            self.check_sync_waiters().await;
            if self.try_finish_stop().await {
                break;
            }
            tokio::select! {
                message = control.recv(), if control_open => match message {
                    Some(message) => self.on_control(message, &accept).await,
                    None => {
                        control_open = false;
                        self.begin_stop(None, &accept);
                    }
                },
                Some(event) = events.recv() => self.on_session_event(event).await,
                Some(message) = internal.recv() => self.on_internal(message).await,
                _ = save.tick() => {
                    self.wake_planners();
                    self.save_dirty().await;
                    self.events.flush();
                    self.send_acks(false).await;
                    self.feed_acks(false).await;
                }
                _ = purge.tick() => self.daily_cleanup(),
                _ = pull.tick() => self.pull_all(),
            }
        }
        accept.abort();
        self.stop_enroll_dials();
    }

    /// While unenrolled, dials each `[network.addresses]` entry in turn to be enrolled by the
    /// member there (`transport::enroll`), in rounds with a pause that doubles up to
    /// [`MAX_ENROLL_REDIAL`], until a dial succeeds or the device is enrolled otherwise. This
    /// reaches a member that cannot dial this device, as behind a stateful firewall.
    pub(super) fn spawn_enroll_dials(&self) -> Option<JoinHandle<()>> {
        let addresses = self.config.network.addresses.clone();
        if self.enrolled || addresses.is_empty() {
            return None;
        }
        let (transport, internal) = (self.transport.clone(), self.internal.clone());
        Some(tokio::spawn(async move {
            let mut pause = FIRST_ENROLL_REDIAL;
            loop {
                for addr in &addresses {
                    if transport.is_enrolled() {
                        return;
                    }
                    match transport.connect_enrolling(addr.clone()).await {
                        Ok(session) => {
                            let _ = internal.send(Internal::Session(session));
                            return;
                        }
                        Err(error) => debug!(
                            endpoint = %addr.id,
                            error = %crate::text::error_chain(&error),
                            "enrollment dial failed"
                        ),
                    }
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(MAX_ENROLL_REDIAL);
            }
        }))
    }

    pub(super) fn stop_enroll_dials(&mut self) {
        if let Some(task) = self.enroll_dials.take() {
            task.abort();
        }
    }

    fn spawn_accept(&self) -> JoinHandle<()> {
        let (transport, internal) = (self.transport.clone(), self.internal.clone());
        tokio::spawn(async move {
            while let Some(incoming) = transport.accept().await {
                let internal = internal.clone();
                tokio::spawn(async move {
                    match incoming.establish().await {
                        Ok(session) => {
                            let _ = internal.send(Internal::Session(session));
                        }
                        Err(error) => debug!(%error, "incoming connection refused"),
                    }
                });
            }
        })
    }

    pub(super) async fn drain_pending(&mut self) {
        while let Some((folder, event)) = self.pending.pop_front() {
            self.feed(&folder, event).await;
        }
    }

    /// Hands one event to the folder's planner and executes what it returns.
    pub(super) async fn feed(&mut self, folder: &str, event: Event) {
        if let Some(commands) = self.plan(folder, event) {
            self.execute(folder, commands).await;
        }
    }

    /// Feeds a peer's batch; true when the folder's planner took it without rejecting it.
    pub(super) async fn feed_batch(&mut self, folder: &str, batch: SignedBatch) -> bool {
        let author = batch.author;
        let Some(commands) = self.plan(folder, Event::RemoteBatch(batch)) else {
            return false;
        };
        let rejected = commands.iter().any(|command| {
            matches!(
                command,
                Command::Report(StatusEvent::BatchRejected { author: rejected, .. })
                    if *rejected == author
            )
        });
        self.execute(folder, commands).await;
        !rejected
    }

    /// The commands the folder's planner returns for `event`; `None` when it does not run.
    fn plan(&mut self, folder: &str, event: Event) -> Option<Vec<Command>> {
        let runtime = self.folders.get_mut(folder)?;
        let planner = runtime.planner.as_mut()?;
        let commands = planner.handle(now(), event);
        // The planner lifts a guard pause by itself once nothing is held any more.
        if planner.delete_guard_paused().is_none() {
            runtime.clear_guard_pause();
        }
        runtime.dirty = true;
        self.events.folder(folder);
        Some(commands)
    }

    /// A new effective spec, from a peer's log entries or this device's own apply. The first
    /// one an unenrolled device gets is its enrollment: its folders start then.
    pub(super) async fn spec_changed(&mut self, spec: EffectiveSpec) {
        self.spec = spec.clone();
        self.events.cluster();
        if !self.enrolled {
            self.enrolled = true;
            info!(device = %self.me, "enrolled in the cluster; starting folders");
            for folder in self.config.folders.clone() {
                self.start_folder(folder).await;
            }
        } else {
            let folders: Vec<String> = self.folders.keys().cloned().collect();
            for folder in folders {
                self.pending
                    .push_back((folder.clone(), Event::SpecChanged(spec.clone())));
                // A member that left may have been the last one that had not answered.
                self.fail_unfetchable(&folder);
                // Which acknowledgements count follows the members.
                self.acks_changed(&folder);
            }
        }
        self.dial_missing();
    }

    pub(super) fn begin_stop(
        &mut self,
        reply: Option<oneshot::Sender<()>>,
        accept: &JoinHandle<()>,
    ) {
        accept.abort();
        self.stop_enroll_dials();
        self.sync_waiters.clear();
        for runtime in self.folders.values_mut() {
            runtime.stop_watching();
            runtime.scan_queue.clear();
        }
        // A dropped handle (no reply) still stops the loop.
        self.stopping = Some(reply.unwrap_or_else(|| oneshot::channel().0));
    }

    /// Once no step is in flight, saves every folder and reports the stop as done.
    async fn try_finish_stop(&mut self) -> bool {
        if self.stopping.is_none()
            || !self.pending.is_empty()
            || self
                .folders
                .values()
                .any(|runtime| !runtime.steps.is_empty())
        {
            return false;
        }
        for runtime in self.folders.values_mut() {
            runtime.dirty = true;
        }
        self.save_dirty().await;
        if let Some(reply) = self.stopping.take() {
            let _ = reply.send(());
        }
        true
    }
}
