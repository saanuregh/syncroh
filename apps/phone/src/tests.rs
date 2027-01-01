// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Screens in states that are hard to reach by using the app; `tests/phone.rs` uses it.

use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use nsh_base::nav_stack;
use nsh_core::JsonValue;
use nsh_core::element::{Component, Os};
use nsh_core::prelude::*;
use nsh_engine::{EngineConfig, Environment, Root};
use nsh_testing::Headless;
use syncroh_phone::phone::{Allowed, Choices, JoinState, Look, Phone, Status};
use syncroh_phone::{FolderOverview, Health, Need, NeedKind, Overview, State};

use crate::platform::phone;
use crate::root::{Route, Shown};
use crate::screens::{home, join, settings, setup};

const LIMIT: Duration = Duration::from_secs(30);

/// The app's logic, which these tests need only to receive what is pressed.
fn a_phone() -> &'static Arc<Phone> {
    static DIR: LazyLock<tempfile::TempDir> = LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: the tests read this variable only after this ran, once.
        unsafe { std::env::set_var("SYNCROH_PHONE", dir.path()) };
        dir
    });
    LazyLock::force(&DIR);
    phone().unwrap()
}

fn start<C: Component<Props: Default>>() -> Headless {
    start_on::<C>(Os::Android)
}

/// Acts as a phone with `os` for what the screens say. The system behind them is the computer's.
fn start_on<C: Component<Props: Default>>(os: Os) -> Headless {
    a_phone();
    let environment = Environment {
        os,
        ..Environment::default()
    };
    Headless::start(EngineConfig {
        environment,
        ..EngineConfig::new(Root::of::<C>())
    })
    .unwrap()
}

fn see(app: &mut Headless, what: &str) {
    let start = Instant::now();
    while let Err(error) = app.wait_for(what) {
        assert!(start.elapsed() < LIMIT, "{error}");
    }
}

fn state(health: Health, label: &str) -> State {
    State {
        health,
        label: label.to_owned(),
        detail: "As far as this phone knows.".to_owned(),
    }
}

fn overview() -> Overview {
    let folder = |id: &str, health, label| FolderOverview {
        id: id.to_owned(),
        path: format!("/files/{id}").into(),
        state: state(health, label),
    };
    Overview {
        device: "pixel-9".to_owned(),
        state: state(Health::NeedsYou, "1 needs you"),
        paused: false,
        others: 3,
        others_online: 2,
        folders: vec![
            folder("Camera", Health::Synced, "synced"),
            folder("notes", Health::NeedsYou, "deletes held"),
        ],
        offered: vec!["Music".to_owned()],
        needs: vec![Need {
            id: "folder-notes".to_owned(),
            kind: NeedKind::Folder,
            subject: "notes".to_owned(),
            text: "24 files were deleted here.".to_owned(),
        }],
    }
}

static OPENED: Mutex<Vec<Route>> = Mutex::new(Vec::new());

#[component]
fn NeedyHome() -> impl IntoElement {
    let now = overview();
    let shown = Shown {
        status: Status {
            title: "1 needs you".to_owned(),
            detail: Some("2 of 3 devices online".to_owned()),
            look: Look::NeedsYou,
        },
        running: true,
        failed: None,
    };
    nav_stack().flex_1().child(home::screen(
        a_phone(),
        signal(shown),
        signal(Some(now)),
        |route| OPENED.lock().unwrap().push(route),
    ))
}

#[test]
fn the_home_screen_leads_to_what_needs_the_user() {
    let mut app = start::<NeedyHome>();
    see(&mut app, "2 of 3 devices online");
    app.press("24 files were deleted here.").unwrap();
    app.press("role:button[Add Music]").unwrap();
    app.press("Camera").unwrap();
    app.press("role:button[Settings]").unwrap();
    let opened = OPENED.lock().unwrap();
    assert_eq!(
        *opened,
        [
            Route::Manage("/folders/notes".to_owned()),
            Route::AddFolder("Music".to_owned()),
            Route::Folder("Camera".to_owned()),
            Route::Settings,
        ]
    );
}

#[component]
fn HomeThatFailed() -> impl IntoElement {
    let why = "The device key cannot be read";
    let shown = Shown {
        status: Status {
            title: "Could not start".to_owned(),
            detail: Some(why.to_owned()),
            look: Look::Broken,
        },
        running: false,
        failed: Some(why.to_owned()),
    };
    nav_stack()
        .flex_1()
        .child(home::screen(a_phone(), signal(shown), signal(None), |_| {}))
}

#[test]
fn an_engine_that_did_not_start_says_why() {
    let mut app = start::<HomeThatFailed>();
    see(&mut app, "The device key cannot be read");
    assert!(app.screen().enabled("role:button[Sync now]").unwrap());
    assert!(!app.screen().enabled("role:button[Pause syncing]").unwrap());
}

#[component]
fn SetupWithoutFiles() -> impl IntoElement {
    nav_stack()
        .flex_1()
        .child(setup::screen(a_phone(), signal(Allowed::default())))
}

#[test]
fn nothing_goes_on_without_access_to_files() {
    let mut app = start::<SetupWithoutFiles>();
    see(&mut app, "role:button[Allow files to continue]");
    let screen = app.screen();
    assert!(
        !screen
            .enabled("role:button[Allow files to continue]")
            .unwrap()
    );
    for what in ["files", "notifications", "your local network"] {
        assert!(
            screen
                .enabled(&format!("role:button[Allow {what}]"))
                .unwrap()
        );
    }
}

#[component]
fn SetupOnIos() -> impl IntoElement {
    let allowed = Allowed {
        files: true,
        ..Allowed::default()
    };
    nav_stack()
        .flex_1()
        .child(setup::screen(a_phone(), signal(allowed)))
}

#[test]
fn an_iphone_asks_only_for_what_ios_has() {
    let mut app = start_on::<SetupOnIos>(Os::Ios);
    see(&mut app, "role:button[Continue]");
    let screen = app.screen();
    for (what, there) in [
        ("notifications", 1),
        ("background app refresh", 1),
        ("files", 0),
        ("your local network", 0),
    ] {
        let button = format!("role:button[Allow {what}]");
        assert_eq!(screen.count(&button).unwrap(), there, "{what}");
    }
}

#[component]
fn SettingsScreen() -> impl IntoElement {
    nav_stack().flex_1().child(settings::screen(
        a_phone(),
        signal(Choices::default()),
        signal(Allowed::default()),
        |_| {},
    ))
}

#[test]
fn the_settings_use_the_words_of_the_system() {
    let ios = [
        "Background App Refresh",
        "Stop in Low Power Mode",
        "Now and then, when iOS allows it. Off: only while syncroh is open",
    ];
    let android = [
        "Battery limits",
        "Stop in battery saver",
        "Off: only while you use “Sync now”",
    ];
    for (os, own, others) in [(Os::Ios, ios, android), (Os::Android, android, ios)] {
        let mut app = start_on::<SettingsScreen>(os);
        see(&mut app, "When to sync");
        for text in own {
            assert!(app.screen().shows(text), "{text}");
        }
        for text in others {
            assert!(!app.screen().shows(text), "{text}");
        }
    }
}

#[component]
fn Confirming() -> impl IntoElement {
    let confirm = JoinState::Confirm {
        root: format!("sha384:{}", "0123456789abcdef".repeat(6)),
        inviter: "nas".to_owned(),
    };
    nav_stack()
        .flex_1()
        .child(join::screen(a_phone(), signal(confirm), || None))
}

#[test]
fn the_user_compares_the_root_after_typing_words() {
    let mut app = start::<Confirming>();
    see(&mut app, "The device that invites calls itself nas.");
    let root = "0123 4567 89ab cdef ".repeat(6);
    see(&mut app, root.trim());
    see(&mut app, "role:button[They are the same]");
    see(&mut app, "role:button[They differ: do not join]");
}

#[component]
fn Joining() -> impl IntoElement {
    nav_stack().flex_1().child(join::screen(
        a_phone(),
        signal(JoinState::Idle(None)),
        || None,
    ))
}

#[test]
fn the_camera_that_fails_leaves_the_other_ways() {
    let mut app = start::<Joining>();
    see(&mut app, "role:button[Scan the code]");
    app.press("role:button[Scan the code]").unwrap();
    see(
        &mut app,
        "Point the camera at the code on the other device.",
    );
    let other = JsonValue::String("https://example.org".to_owned());
    app.native_event("id:camera", "code", other).unwrap();
    let why = JsonValue::String("it is in use".to_owned());
    app.native_event("id:camera", "problem", why).unwrap();
    see(&mut app, "The camera does not work: it is in use");
    see(&mut app, "role:button[Paste the link]");
}
