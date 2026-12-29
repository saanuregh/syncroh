// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app as a user goes through it, without a window, with a computer of the cluster in the
//! same process.

#![cfg(unix)]

#[path = "../../../crates/syncroh-node/tests/node_support/mod.rs"]
mod node_support;
#[path = "../../../crates/syncroh-node/tests/pairing_support/mod.rs"]
mod pairing_support;

use std::fs;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use node_support::*;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::{DialogAnswer, Headless};
use pairing_support::{admin, invite};

/// Waits until the screen shows `what`.
fn see(app: &mut Headless, what: &str) {
    let start = Instant::now();
    while let Err(error) = app.wait_for(what) {
        assert!(start.elapsed() < WAIT, "{error}");
    }
}

fn soon(what: &str, check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < WAIT, "timed out waiting until {what}");
        sleep(Duration::from_millis(50));
    }
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn a_new_phone_joins_syncs_a_folder_and_stops_again() {
    let phone = TempDir::new().unwrap();
    // SAFETY: nothing else runs in this process yet, and this file has one test.
    unsafe { std::env::set_var("SYNCROH_PHONE", phone.path()) };
    let engine = phone.path().join("app/syncroh");
    fs::create_dir_all(&engine).unwrap();
    fs::write(
        engine.join("syncroh.toml"),
        "[device]\nname = \"phone\"\nkey_backend = \"keychain\"\n\
         [network]\nrelays = \"none\"\nlocal_discovery = false\n[ui]\naddress = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let computer = Device::new("a", 11);
    let (_cluster, node) = runtime.block_on(admin(&computer));
    let link = runtime.block_on(invite(&node, "phone", &["docs"])).link;
    computer.write("docs", "hello.txt", b"hello phone");

    let root = Root::of::<syncroh_phone_app::App>();
    let mut app = Headless::start(EngineConfig::new(root)).unwrap();
    see(&mut app, "Welcome to syncroh");
    app.press("role:button[Continue]").unwrap();
    see(&mut app, "Join your devices");

    // Something else is on the clipboard.
    app.press("role:button[Paste the link]").unwrap();
    see(
        &mut app,
        "Copy the invite link first; it starts with syncroh://",
    );
    app.press("role:button[Type the 12 words]").unwrap();
    app.type_text("label:The 12 words of the invite", "one two three")
        .unwrap();
    see(&mut app, "3 of 12 words");
    assert!(!app.screen().enabled("role:button[3 of 12 words]").unwrap());
    app.back().unwrap();
    app.set_clipboard(Some(link));
    app.press("role:button[Paste the link]").unwrap();

    see(&mut app, "Shared with this phone");
    app.press("role:button[Add docs]").unwrap();
    see(&mut app, "It is created if needed.");
    app.press("role:button[Add folder]").unwrap();
    see(&mut app, "All synced");
    let files = phone.path().join("files/docs");
    soon("the computer's file is on the phone", || {
        text(&files.join("hello.txt")) == "hello phone"
    });
    fs::write(files.join("back.txt"), "hello computer").unwrap();
    app.press("role:button[Sync now]").unwrap();
    soon("the phone's file is on the computer", || {
        computer.read("docs", "back.txt").as_deref() == Some(b"hello computer")
    });

    app.press("role:button[Pause syncing]").unwrap();
    see(&mut app, "role:button[Continue syncing]");
    assert!(!app.screen().enabled("role:button[Sync now]").unwrap());
    app.press("role:button[Continue syncing]").unwrap();
    see(&mut app, "All synced");

    app.press("role:button[Settings]").unwrap();
    see(&mut app, "When to sync");
    app.press("role:switch[Only on Wi-Fi]").unwrap();
    let settings = phone.path().join("app/settings.toml");
    soon("the choice is kept", || {
        text(&settings).contains("only_wifi = false")
    });
    app.press("role:button[Manage devices, conflicts and trash]")
        .unwrap();
    see(&mut app, "Manage");
    app.back().unwrap();
    app.back().unwrap();

    app.press("docs").unwrap();
    see(&mut app, "Conflicts, trash and history");
    app.on_dialog(|_| DialogAnswer::Press("Cancel".to_owned()));
    app.press("role:button[Stop syncing on this phone]")
        .unwrap();
    see(&mut app, "Conflicts, trash and history");
    app.on_dialog(|dialog| {
        assert_eq!(dialog.title.as_deref(), Some("Stop syncing docs?"));
        DialogAnswer::Press("Stop syncing".to_owned())
    });
    app.press("role:button[Stop syncing on this phone]")
        .unwrap();
    see(&mut app, "role:button[Add docs]");
    assert_eq!(text(&files.join("hello.txt")), "hello phone", "files stay");
}
