// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When the app runs the engine, on a phone whose network, battery and permissions the test sets.

#![cfg(unix)]

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use syncroh_phone::phone::*;
use syncroh_phone::{KeyVault, NetworkKind, VaultError};
use tokio::sync::watch;
use tokio::time::timeout;

#[derive(Default)]
struct Vault(Mutex<Option<Vec<u8>>>, Mutex<bool>);

impl KeyVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        if *self.1.lock().unwrap() {
            return Err(VaultError("the phone is locked".to_owned()));
        }
        Ok(self.0.lock().unwrap().clone())
    }

    fn store(&self, secret: &[u8]) -> Result<(), VaultError> {
        *self.0.lock().unwrap() = Some(secret.to_vec());
        Ok(())
    }
}

struct TestSystem {
    home: PathBuf,
    vault: Arc<Vault>,
    allowed: Mutex<Allowed>,
    conditions: watch::Sender<Conditions>,
    /// What the app last asked for.
    background: watch::Sender<bool>,
    shown: watch::Sender<Option<Status>>,
    suspends: bool,
}

const ON_WIFI: Conditions = Conditions {
    network_id: Some(1),
    network: NetworkKind::Wifi,
    ..Conditions::UNKNOWN
};

impl System for TestSystem {
    fn home(&self) -> PathBuf {
        self.home.clone()
    }
    fn phone_name(&self) -> String {
        "Pixel 9 (Anna's)".to_owned()
    }
    fn vault(&self) -> Arc<dyn KeyVault> {
        self.vault.clone()
    }
    fn folder_base(&self) -> Option<PathBuf> {
        None
    }
    fn watch_files(&self) -> bool {
        true
    }
    fn suspends(&self) -> bool {
        self.suspends
    }
    fn allowed(&self) -> Allowed {
        *self.allowed.lock().unwrap()
    }
    fn conditions(&self) -> watch::Receiver<Conditions> {
        self.conditions.subscribe()
    }
    fn hear_local_network(&self, _on: bool) {}
    fn keep_awake(&self, _on: bool) {}
    fn run_in_background(&self, on: bool) {
        self.background.send_replace(on);
    }
    fn show_status(&self, status: &Status) {
        self.shown.send_replace(Some(status.clone()));
    }
    fn needs_you(&self, _title: &str, _text: &str) {}
    fn nothing_needs_you(&self) {}
}

struct Setup {
    phone: Arc<Phone>,
    system: Arc<TestSystem>,
    _dir: tempfile::TempDir,
}

fn setup(conditions: Conditions) -> Setup {
    setup_as(conditions, false)
}

/// With `suspends`, on a system that gives the app turns.
fn setup_as(conditions: Conditions, suspends: bool) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("syncroh");
    fs::create_dir(&engine).unwrap();
    fs::write(
        engine.join("syncroh.toml"),
        "[device]\nname = \"pixel\"\nkey_backend = \"keychain\"\n\
         [network]\nrelays = \"none\"\nlocal_discovery = false\n[ui]\naddress = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let system = Arc::new(TestSystem {
        home: dir.path().to_owned(),
        vault: Arc::default(),
        allowed: Mutex::new(Allowed {
            files: true,
            ..Allowed::default()
        }),
        conditions: watch::Sender::new(conditions),
        background: watch::Sender::new(false),
        shown: watch::Sender::new(None),
        suspends,
    });
    Setup {
        phone: Phone::start(system.clone()).unwrap(),
        system,
        _dir: dir,
    }
}

impl Setup {
    /// Waits until the engine is like this.
    async fn wait(&self, what: &str, like: impl Fn(&EngineState) -> bool) -> EngineState {
        let mut engine = self.phone.engine();
        let found = timeout(Duration::from_secs(30), engine.wait_for(|now| like(now))).await;
        found.expect(what).unwrap().clone()
    }

    async fn runs(&self) {
        self.wait("the engine runs", |now| {
            matches!(now, EngineState::Running(_))
        })
        .await;
    }

    async fn waits(&self, reason: &str) {
        self.wait(
            reason,
            |now| matches!(now, EngineState::Waiting(text) if *text == reason),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_runs_while_the_phone_and_the_user_allow_it() {
    let setup = setup(ON_WIFI);
    let (phone, system) = (&setup.phone, &setup.system);
    setup.waits("Syncing is switched off").await;
    phone.change(|choices| choices.set_up = true);
    setup.runs().await;
    system
        .background
        .subscribe()
        .wait_for(|on| *on)
        .await
        .unwrap();

    // The network is away for a moment only: the same engine goes on.
    let EngineState::Running(before) = phone.engine().borrow().clone() else {
        panic!("it runs");
    };
    system.conditions.send_replace(Conditions::UNKNOWN);
    tokio::time::sleep(Duration::from_secs(1)).await;
    system.conditions.send_replace(ON_WIFI);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let EngineState::Running(after) = phone.engine().borrow().clone() else {
        panic!("it still runs");
    };
    assert!(Arc::ptr_eq(&before, &after));

    system.conditions.send_replace(Conditions {
        battery_saver: true,
        ..ON_WIFI
    });
    setup.waits("Waiting until battery saver is off").await;
    let mut shown = system.shown.subscribe();
    let title = |status: &Option<Status>| status.as_ref().map(|status| status.title.clone());
    timeout(
        Duration::from_secs(5),
        shown.wait_for(|status| {
            title(status).unwrap_or_default() == "Waiting until battery saver is off"
        }),
    )
    .await
    .expect("the notification says so")
    .unwrap();

    // A screen that needs the engine gets it whatever the conditions are.
    let needed = phone.needed();
    setup.runs().await;
    drop(needed);
    setup.waits("Waiting until battery saver is off").await;

    phone.change(|choices| choices.switched_on = false);
    setup.waits("Syncing is switched off").await;
    system
        .background
        .subscribe()
        .wait_for(|on| !*on)
        .await
        .unwrap();
    let name = phone
        .with_engine(|app| async move { Ok(app.device_name()) })
        .await;
    assert_eq!(name.unwrap(), "pixel");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_never_runs_without_access_to_files() {
    let setup = setup(ON_WIFI);
    let phone = &setup.phone;
    phone.change(|choices| choices.set_up = true);
    setup.runs().await;
    setup.system.allowed.lock().unwrap().files = false;
    phone.check();
    setup
        .wait("it stops", |now| matches!(now, EngineState::NoFilesAccess))
        .await;
    let refused = phone.with_engine(|_| async { Ok(()) }).await;
    assert_eq!(
        refused.unwrap_err().to_string(),
        "syncroh has no access to files on this phone"
    );
    setup.system.allowed.lock().unwrap().files = true;
    phone.check();
    setup.runs().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_start_is_tried_again_when_the_user_wants_something() {
    let setup = setup(ON_WIFI);
    let phone = &setup.phone;
    *setup.system.vault.1.lock().unwrap() = true;
    phone.change(|choices| choices.set_up = true);
    setup
        .wait(
            "it fails",
            |now| matches!(now, EngineState::Failed(why) if why.contains("the phone is locked")),
        )
        .await;
    let mut messages = phone.messages();
    phone.act(|_| async { Ok(()) });
    let said = timeout(Duration::from_secs(10), messages.recv()).await;
    assert!(said.unwrap().unwrap().contains("the phone is locked"));
    *setup.system.vault.1.lock().unwrap() = false;
    phone.with_engine(|_| async { Ok(()) }).await.unwrap();
    setup.runs().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn choices_outlive_the_app() {
    let setup = setup(Conditions::UNKNOWN);
    setup.phone.change(|choices| {
        choices.set_up = true;
        choices.run.only_wifi = false;
    });
    let again = Phone::start(setup.system.clone()).unwrap();
    let choices = *again.choices().borrow();
    assert!(choices.set_up && !choices.run.only_wifi && choices.switched_on);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_invite_is_told_and_can_be_tried_again() {
    let setup = setup(ON_WIFI);
    let mut joining = setup.phone.joining();
    setup.phone.join("syncroh://nothing".to_owned());
    let state = timeout(
        Duration::from_secs(30),
        joining.wait_for(|state| matches!(state, JoinState::Idle(Some(_)))),
    );
    state.await.expect("the join fails").unwrap();
    setup.phone.cancel_join();
    assert_eq!(*setup.phone.joining().borrow(), JoinState::Idle(None));
}

/// Whether another engine could start, which this one's lock would prevent.
fn is_released(setup: &Setup) -> bool {
    syncroh_node::api::lock_state_dir(&setup.system.home.join("syncroh")).is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_runs_only_in_the_turns_the_system_gives() {
    const SUSPENDED: &str = "Syncs while syncroh is open";
    let setup = setup_as(ON_WIFI, true);
    let phone = &setup.phone;
    phone.change(|choices| choices.set_up = true);
    setup.waits(SUSPENDED).await;
    // Nothing else is worth being ended by the system for.
    let needed = phone.needed();
    tokio::time::sleep(Duration::from_millis(300)).await;
    setup.waits(SUSPENDED).await;
    drop(needed);

    let on_screen = phone.turn();
    setup.runs().await;
    assert!(!is_released(&setup));

    // The user leaves: the turn ends once this phone synced, without the wait for a network that
    // comes back.
    let left = std::time::Instant::now();
    assert!(phone.sync_and_end(on_screen, std::future::pending()).await);
    assert!(is_released(&setup));
    assert!(left.elapsed() < Duration::from_secs(20));
    setup.waits(SUSPENDED).await;

    // The system wakes the app, and wants it back at once.
    let over = tokio::time::sleep(Duration::from_millis(500));
    assert!(!phone.sync_and_end(phone.turn(), over).await);
    assert!(is_released(&setup));

    // The user comes back meanwhile: the engine goes on.
    let woken = phone.turn();
    setup.runs().await;
    let on_screen = phone.turn();
    phone.sync_and_end(woken, std::future::ready(())).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    setup.runs().await;
    drop(on_screen);
    setup.waits(SUSPENDED).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_turn_without_a_screen_follows_the_users_rules() {
    let setup = setup_as(ON_WIFI, true);
    let phone = &setup.phone;
    phone.change(|choices| {
        choices.set_up = true;
        choices.switched_on = false;
    });
    let forever = std::future::pending;
    // The switch is about the time without a screen.
    let on_screen = phone.turn();
    setup.runs().await;
    assert!(!phone.sync_and_end(on_screen, forever()).await);
    assert!(is_released(&setup));
    phone.change(|choices| choices.switched_on = true);
    setup.system.conditions.send_replace(Conditions {
        network: NetworkKind::Cellular,
        metered: true,
        ..ON_WIFI
    });
    assert!(!phone.sync_and_end(phone.turn(), forever()).await);
    assert!(is_released(&setup));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_turn_lets_what_the_user_started_come_to_its_end() {
    let setup = setup_as(ON_WIFI, true);
    let phone = &setup.phone;
    phone.change(|choices| {
        choices.set_up = true;
        choices.switched_on = false;
    });
    let on_screen = phone.turn();
    setup.runs().await;
    let (finish, finished) = tokio::sync::oneshot::channel::<()>();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut messages = phone.messages();
    let tell = done.clone();
    phone.act(move |_| async move {
        let _ = finished.await;
        tell.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let leaving = phone.sync_and_end(on_screen, std::future::pending());
    let later = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!is_released(&setup), "it goes on without the screen");
        finish.send(()).unwrap();
    };
    tokio::join!(leaving, later);
    assert!(done.load(std::sync::atomic::Ordering::Relaxed) && is_released(&setup));

    // Time runs out: what is cut off is no failure to tell.
    let on_screen = phone.turn();
    setup.runs().await;
    phone.act(|app| async move {
        loop {
            app.overview().await?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let over = tokio::time::sleep(Duration::from_millis(500));
    phone.sync_and_end(on_screen, over).await;
    assert!(is_released(&setup));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(messages.try_recv().is_err());
}
