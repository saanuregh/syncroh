// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app without its screens: it runs the engine whenever the phone and the user's choices
//! allow it, and keeps what the screens show. Android and iOS share all of it; what only the
//! system can do is behind [`System`].

mod joining;
mod settings;
mod status;
mod system;
mod turn;

use std::fs;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Notify, broadcast, watch};
use tokio::time::{sleep, timeout};
use tracing::{error, warn};

pub use joining::JoinState;
pub use settings::Choices;
pub use status::{Look, Status, capitalized};
pub use system::{AWAKE_LIMIT, Allowed, Conditions, System};
pub use turn::Turn;

use crate::app::{StartOptions, SyncApp, runtime, suggested_device_name};
use crate::error::AppError;
use crate::overview::OverviewListener;
use crate::run_conditions::{DeviceConditions, wait_reason};
use joining::Joining;
use settings::Settings;
use syncroh_node::api::{Health, Overview};
use turn::SUSPENDED;

/// Wi-Fi often comes back at once, as when the phone changes access points.
const BEFORE_STOP: Duration = Duration::from_secs(5);
const RETRY_EVERY: Duration = Duration::from_secs(60);
/// Between two files, or before the answer to what was just sent.
const BEFORE_SLEEP: Duration = Duration::from_secs(10);
/// Messages kept for a screen that is slow to show them.
const MESSAGES: usize = 8;

/// What the engine does now.
#[derive(Clone)]
pub enum EngineState {
    /// Stopped until a condition of the phone or the user changes; the text says which.
    Waiting(&'static str),
    /// Stopped because the user has not given access to files, or took it back.
    NoFilesAccess,
    Starting,
    Running(Arc<SyncApp>),
    /// It did not start; it is tried again.
    Failed(String),
}

/// What the engine should do.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Wish {
    Run {
        local_network: bool,
    },
    Wait(&'static str),
    NoFilesAccess,
    /// No time is left before the system suspends the app.
    Suspend,
}

/// The app. There is one in the process, whether a screen is open or not.
pub struct Phone {
    system: Arc<dyn System>,
    settings: Settings,
    engine: watch::Sender<EngineState>,
    /// The engine's last word, which stays when it stops.
    overview: watch::Sender<Option<Overview>>,
    allowed: watch::Sender<Allowed>,
    /// How many screens and actions need the engine whatever the conditions are.
    needs: watch::Sender<usize>,
    /// How many turns the system gives the app now, if it suspends the app outside of them.
    turns: watch::Sender<usize>,
    /// Whether the engine holds no file and no lock.
    released: watch::Sender<bool>,
    /// Keeps one, so that it counts also when it comes just before the wait for it.
    retry: Notify,
    /// Whether files move now, to or from this phone.
    busy: watch::Sender<bool>,
    joining: Joining,
    messages: broadcast::Sender<String>,
    background: Mutex<()>,
}

impl Phone {
    /// Starts the app on its own threads. Call it once per process.
    pub fn start(system: Arc<dyn System>) -> Result<Arc<Phone>, AppError> {
        let home = system.home();
        fs::create_dir_all(&home).map_err(|error| {
            AppError::new(format!("cannot create the app's directory: {error}"))
        })?;
        let phone = Arc::new(Phone {
            settings: Settings::open(home.join("settings.toml")),
            engine: watch::Sender::new(EngineState::Starting),
            overview: watch::Sender::new(None),
            allowed: watch::Sender::new(system.allowed()),
            needs: watch::Sender::new(0),
            turns: watch::Sender::new(0),
            released: watch::Sender::new(true),
            retry: Notify::new(),
            busy: watch::Sender::new(false),
            joining: Joining::default(),
            messages: broadcast::Sender::new(MESSAGES),
            background: Mutex::default(),
            system,
        });
        let runtime = runtime()?;
        let wishes = watch::Sender::new(phone.wish());
        runtime.spawn(phone.clone().keep_running(wishes.subscribe()));
        runtime.spawn(phone.clone().watch_wishes(wishes));
        runtime.spawn(phone.clone().watch_network());
        runtime.spawn(phone.clone().keep_awake());
        runtime.spawn(phone.clone().show_status());
        Ok(phone)
    }

    pub fn engine(&self) -> watch::Receiver<EngineState> {
        self.engine.subscribe()
    }

    pub fn overview(&self) -> watch::Receiver<Option<Overview>> {
        self.overview.subscribe()
    }

    pub fn allowed(&self) -> watch::Receiver<Allowed> {
        self.allowed.subscribe()
    }

    pub fn choices(&self) -> watch::Receiver<Choices> {
        self.settings.watch()
    }

    pub fn joining(&self) -> watch::Receiver<JoinState> {
        self.joining.watch()
    }

    /// Why something the user started failed, for the screen that is open.
    pub fn messages(&self) -> broadcast::Receiver<String> {
        self.messages.subscribe()
    }

    pub fn status(&self) -> Status {
        Status::of(&self.engine.borrow(), self.overview.borrow().as_ref())
    }

    pub fn change(&self, change: impl FnOnce(&mut Choices)) {
        self.settings.change(change);
    }

    /// Looks again at what the user allows, and that the system still runs the app in the
    /// background. Call it whenever the app comes to the screen or the system wakes it.
    pub fn check(&self) {
        self.settings.read_again();
        let allowed = self.system.allowed();
        self.allowed.send_if_modified(|old| {
            let changed = *old != allowed;
            *old = allowed;
            changed
        });
        self.follow_background();
    }

    /// Runs the app in the background, or no longer, as the user wants it now. The lock keeps two
    /// threads from leaving it as it was before the last change.
    fn follow_background(&self) {
        let _one = self
            .background
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let on = self.settings.watch().borrow().background();
        self.system.run_in_background(on);
    }

    /// Keeps the engine running, whatever the conditions are, until the answer is dropped.
    #[must_use = "the engine is needed only as long as this is kept"]
    pub fn needed(self: &Arc<Self>) -> Needed {
        self.needs.send_modify(|needs| *needs += 1);
        Needed(self.clone())
    }

    /// Runs `work` with the engine, which starts for it if it does not run.
    pub async fn with_engine<T, F>(
        self: &Arc<Self>,
        work: impl FnOnce(Arc<SyncApp>) -> F,
    ) -> Result<T, AppError>
    where
        F: Future<Output = Result<T, AppError>>,
    {
        let _needed = self.needed();
        let mut engine = self.engine.subscribe();
        if matches!(*engine.borrow_and_update(), EngineState::Failed(_)) {
            self.retry.notify_one();
            let _ = engine.changed().await;
        }
        let settled = engine
            .wait_for(|state| !matches!(state, EngineState::Starting | EngineState::Waiting(_)))
            .await
            .map(|state| state.clone());
        match settled {
            Ok(EngineState::Running(app)) => work(app).await,
            Ok(EngineState::Failed(error)) => Err(AppError::new(error)),
            _ => Err(AppError::new(
                "syncroh has no access to files on this phone",
            )),
        }
    }

    /// Does `work` with the engine, even when the screen closes, and tells why it failed.
    pub fn act<F>(self: &Arc<Self>, work: impl FnOnce(Arc<SyncApp>) -> F + Send + 'static)
    where
        F: Future<Output = Result<(), AppError>> + Send,
    {
        let phone = self.clone();
        self.spawn(async move {
            match phone.with_engine(work).await {
                Ok(()) => {}
                // The user left meanwhile, and sees the state when they come back.
                Err(AppError::Stopped) if phone.system.suspends() => {}
                // Without a screen nobody waits for it.
                Err(error) => drop(phone.messages.send(capitalized(&error.to_string()))),
            }
        });
    }

    /// Runs `work` on the app's own threads.
    pub fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        match runtime() {
            Ok(runtime) => drop(runtime.spawn(work)),
            Err(error) => error!(%error, "the app cannot work"),
        }
    }

    fn wish(&self) -> Wish {
        let allowed = *self.allowed.borrow();
        // Without access Android still lists the files this app made, the folder marker among
        // them. The engine would take every other file for deleted.
        if !allowed.files {
            return Wish::NoFilesAccess;
        }
        if self.system.suspends() && *self.turns.borrow() == 0 {
            return Wish::Suspend;
        }
        let now = *self.system.conditions().borrow();
        let choices = *self.settings.watch().borrow();
        let conditions = DeviceConditions {
            network: now.network,
            metered: now.metered,
            charging: now.charging,
            battery_saver: now.battery_saver,
            // Where the system gives turns, this is about those without a screen: see `turn`.
            switched_on: choices.background() || (self.system.suspends() && choices.set_up),
            needed_now: *self.needs.borrow() > 0,
        };
        match wait_reason(conditions, choices.run) {
            None => Wish::Run {
                local_network: allowed.local_network,
            },
            Some(reason) => Wish::Wait(reason.text()),
        }
    }

    async fn watch_wishes(self: Arc<Self>, wishes: watch::Sender<Wish>) {
        let mut conditions = self.system.conditions();
        let mut choices = self.settings.watch();
        let mut allowed = self.allowed.subscribe();
        let mut needs = self.needs.subscribe();
        let mut turns = self.turns.subscribe();
        loop {
            // Marked as seen first, so that a change while it is read is not lost.
            conditions.mark_unchanged();
            choices.mark_unchanged();
            allowed.mark_unchanged();
            needs.mark_unchanged();
            turns.mark_unchanged();
            let wish = self.wish();
            wishes.send_if_modified(|old| {
                let changed = *old != wish;
                *old = wish;
                changed
            });
            let changed = tokio::select! {
                changed = conditions.changed() => changed,
                changed = choices.changed() => changed,
                changed = allowed.changed() => changed,
                changed = needs.changed() => changed,
                changed = turns.changed() => changed,
            };
            if changed.is_err() {
                warn!("the system no longer reports the phone's conditions");
                return;
            }
        }
    }

    /// Follows the wishes for as long as the process lives.
    async fn keep_running(self: Arc<Self>, mut wishes: watch::Receiver<Wish>) {
        // What the engine was last started for.
        let mut followed = None;
        loop {
            let wish = wishes.borrow_and_update().clone();
            let settled = self.follow(&wish, &mut followed, &mut wishes).await;
            tokio::select! {
                changed = wishes.wait_for(|new| *new != wish) => if changed.is_err() { return },
                () = self.retry.notified() => {}
                () = sleep(RETRY_EVERY), if !settled => {}
            }
        }
    }

    /// Does what `wish` says; false when that failed and is worth another try.
    async fn follow(
        self: &Arc<Self>,
        wish: &Wish,
        followed: &mut Option<Wish>,
        wishes: &mut watch::Receiver<Wish>,
    ) -> bool {
        let runs = matches!(*self.engine.borrow(), EngineState::Running(_));
        match wish {
            Wish::Run { local_network } => {
                if runs {
                    if followed.as_ref() == Some(wish) {
                        return true;
                    }
                    self.stop_engine(EngineState::Starting).await;
                }
                *followed = Some(wish.clone());
                return self.start_engine(*local_network).await;
            }
            Wish::Wait(text) => {
                let back = runs
                    && timeout(BEFORE_STOP, wishes.wait_for(|new| new != wish))
                        .await
                        .is_ok();
                if !back {
                    self.stop_engine(EngineState::Waiting(text)).await;
                }
            }
            Wish::NoFilesAccess => self.stop_engine(EngineState::NoFilesAccess).await,
            Wish::Suspend => {
                self.stop_engine(EngineState::Waiting(SUSPENDED)).await;
                self.joining.forget_unconfirmed();
            }
        }
        true
    }

    async fn start_engine(self: &Arc<Self>, local_network: bool) -> bool {
        self.engine.send_replace(EngineState::Starting);
        let mut released = self.released.subscribe();
        let _ = timeout(RETRY_EVERY, released.wait_for(|released| *released)).await;
        self.released.send_replace(false);
        if local_network {
            self.system.hear_local_network(true);
        }
        let home = self.system.home().join("syncroh");
        let options = StartOptions {
            device_name: suggested_device_name(&self.system.phone_name()),
            config_dir: home.clone(),
            state_dir: home,
            folder_base: self.system.folder_base(),
            watch_files: self.system.watch_files(),
            local_discovery: local_network,
        };
        let listener = Arc::new(Listener(Arc::downgrade(self)));
        match SyncApp::start(options, self.system.vault(), listener).await {
            Ok(app) => {
                self.engine.send_replace(EngineState::Running(app));
                true
            }
            Err(error) => {
                error!(%error, "the engine did not start");
                self.system.hear_local_network(false);
                self.released.send_replace(true);
                self.engine
                    .send_replace(EngineState::Failed(capitalized(&error.to_string())));
                false
            }
        }
    }

    async fn stop_engine(&self, next: EngineState) {
        let before = self.engine.send_replace(next);
        let EngineState::Running(app) = before else {
            return;
        };
        if let Err(error) = app.stop().await {
            error!(%error, "the engine did not stop cleanly");
        }
        let released = self.released.clone();
        self.spawn(async move {
            app.released().await;
            released.send_replace(true);
        });
        self.system.hear_local_network(false);
        self.busy.send_replace(false);
    }

    async fn watch_network(self: Arc<Self>) {
        let mut conditions = self.system.conditions();
        let mut last = conditions.borrow_and_update().network_id;
        while conditions.changed().await.is_ok() {
            let now = conditions.borrow_and_update().network_id;
            if now == last {
                continue;
            }
            last = now;
            let engine = self.engine.borrow().clone();
            if let EngineState::Running(app) = engine {
                app.network_changed().await;
            }
        }
    }

    /// Without this the processor sleeps between packets once the screen is off.
    async fn keep_awake(self: Arc<Self>) {
        let mut busy = self.busy.subscribe();
        loop {
            let moving = *busy.borrow_and_update();
            let wait = if moving {
                self.system.keep_awake(true);
                AWAKE_LIMIT - Duration::from_secs(60)
            } else {
                BEFORE_SLEEP
            };
            if let Ok(changed) = timeout(wait, busy.changed()).await {
                if changed.is_err() {
                    return;
                }
            } else if !moving {
                self.system.keep_awake(false);
                if busy.changed().await.is_err() {
                    return;
                }
            }
        }
    }

    /// Runs the app in the background while the user wants that, with a sign of its state.
    async fn show_status(self: Arc<Self>) {
        let mut engine = self.engine.subscribe();
        let mut overview = self.overview.subscribe();
        let mut choices = self.settings.watch();
        let mut shown = None;
        loop {
            engine.mark_unchanged();
            overview.mark_unchanged();
            let background = choices.borrow_and_update().background();
            let status = background.then(|| self.status());
            if status != shown {
                match &status {
                    Some(status) => {
                        self.system.show_status(status);
                        if shown.is_none() {
                            self.follow_background();
                        }
                    }
                    None => self.follow_background(),
                }
                shown = status;
            }
            let changed = tokio::select! {
                changed = engine.changed() => changed,
                changed = overview.changed() => changed,
                changed = choices.changed() => changed,
            };
            if changed.is_err() {
                return;
            }
        }
    }
}

/// See [`Phone::needed`].
pub struct Needed(Arc<Phone>);

impl Drop for Needed {
    fn drop(&mut self) {
        self.0.needs.send_modify(|needs| *needs -= 1);
    }
}

struct Listener(Weak<Phone>);

impl OverviewListener for Listener {
    fn changed(&self, overview: Overview) {
        let Some(phone) = self.0.upgrade() else {
            return;
        };
        phone.change(|choices| choices.joined = overview.state.health != Health::NotInCluster);
        if overview.needs.is_empty() {
            phone.system.nothing_needs_you();
        }
        phone.overview.send_replace(Some(overview));
    }

    fn needs_you(&self, title: String, text: String) {
        if let Some(phone) = self.0.upgrade() {
            phone.system.needs_you(&title, &text);
        }
    }

    fn busy(&self, busy: bool) {
        if let Some(phone) = self.0.upgrade() {
            phone.busy.send_replace(busy);
        }
    }
}
