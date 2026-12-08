// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Resolving a fork (decisions 28, 50): two admins apply while apart, the log forks, and
//! `cluster export` + `cluster apply` on one of them merges the branches everywhere.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::fs;
use std::path::Path;

use cli_support::*;

const CONFLICT: &str = "warning: cluster changes conflict; resolve with `syncroh cluster export` \
                        + `cluster apply`";

fn head(device: &Device) -> String {
    let status = device.ok(&["cluster", "status"]);
    field(&status, "cluster home head ")
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

/// Exports the spec on `device`, adds a new device `name` to it, and applies it.
fn add_device(device: &Device, name: &str) {
    let key = device.path(&format!("{name}.key"));
    let keygen = device.ok(&["device", "keygen", key.to_str().unwrap(), "--name", name]);
    let spec = device.path(&format!("spec-{name}"));
    device.ok(&["cluster", "export", spec.to_str().unwrap()]);
    let file = spec.join("cluster.toml");
    let mut text = fs::read_to_string(&file).unwrap();
    text += &format!(
        "\n[[device]]\nname = {name:?}\nfingerprint = {:?}\nendpoint_id = {:?}\n",
        quoted(&keygen, "fingerprint"),
        quoted(&keygen, "endpoint_id")
    );
    fs::write(&file, text).unwrap();
    let out = device.ok(&["cluster", "apply", spec.to_str().unwrap()]);
    assert!(out.contains("applied 1 log entry"), "{out}");
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn concurrent_applies_fork_and_export_apply_merges_them() {
    let Pair {
        a,
        b,
        daemon_a,
        daemon_b,
    } = Pair::start();
    wait_until("a hears b", || a.ok(&["status"]).contains("peers: b"));
    let words = b.path("words.txt");
    write_words(&words, 7);
    let promoted = b.ok(&["admin", "promote", "b", "--words-file", arg(&words)]);
    assert!(promoted.contains("b is now an admin"), "{promoted}");
    wait_until("a holds b's promotion", || head(&a) == head(&b));

    // Apart, each admin applies a change on the same head.
    daemon_b.stop();
    add_device(&a, "x");
    daemon_a.stop();
    let daemon_b = b.start();
    add_device(&b, "y");
    let daemon_a = a.start();
    wait_until("both see the fork", || {
        a.ok(&["status"]).contains(CONFLICT) && b.ok(&["status"]).contains(CONFLICT)
    });
    let refused = a.fails(&["device", "remove", "x"]);
    assert!(refused.contains("cluster changes conflict"), "{refused}");

    let merged = a.path("merged");
    a.ok(&["cluster", "export", arg(&merged)]);
    let diff = a.ok(&["cluster", "diff", arg(&merged)]);
    assert!(
        diff.contains("applying will merge this device's head with conflicting head"),
        "{diff}"
    );
    let out = a.ok(&["cluster", "apply", arg(&merged)]);
    assert!(out.contains("applied 1 log entry"), "{out}");
    wait_until("the merge reaches b and the fork clears", || {
        !a.ok(&["status"]).contains(CONFLICT)
            && !b.ok(&["status"]).contains(CONFLICT)
            && head(&a) == head(&b)
    });
    assert!(!a.ok(&["cluster", "status"]).contains("conflicting head"));
    daemon_a.stop();
    daemon_b.stop();
}
