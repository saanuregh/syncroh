// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! M-of-N approvals end to end (plan M2 decisions 10-12): admins `a` and `b` with
//! `approvals = 2`, member `c`. A change proposed on `a` is listed and approved on `b`, then
//! reaches `c`, which never sees the proposal.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::fs;

use cli_support::*;

/// Edits `cluster.toml` of the spec exported from `device` into `dir`, then runs `diff`.
fn edit_spec(device: &Device, dir: &str, edit: impl FnOnce(String) -> String) -> String {
    let spec = device.path(dir);
    let spec_arg = spec.to_str().unwrap();
    device.ok(&["cluster", "export", spec_arg, "--force"]);
    let text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    fs::write(spec.join("cluster.toml"), edit(text)).unwrap();
    device.ok(&["cluster", "diff", spec_arg]);
    spec_arg.to_owned()
}

fn head(device: &Device) -> String {
    let status = device.ok(&["cluster", "status"]);
    let line = field(&status, "cluster home head ");
    line.split_whitespace().next().unwrap().to_owned()
}

#[test]
fn second_admin_approves_a_proposed_change() {
    let Pair {
        a,
        b,
        daemon_a,
        daemon_b,
    } = Pair::start();
    let words = a.path("words.txt");
    let words_arg = words.to_str().unwrap();

    // c enrolls through a; b becomes an admin; then approvals goes to 2.
    let c = Device::new("c");
    let c_key = c.path("c.key");
    let keygen = a.ok(&["device", "keygen", c_key.to_str().unwrap(), "--name", "c"]);
    let (_, a_endpoint) = a.key();
    let root = quoted(&fs::read_to_string(a.config_path()).unwrap(), "root");
    c.write_config(Some(&c_key), &[(&a_endpoint, a.port)], Some(&root));
    let daemon_c = c.start();
    let spec = edit_spec(&a, "spec-c", |text| {
        text + &format!(
            "\n[[device]]\nname = \"c\"\nfingerprint = {:?}\nendpoint_id = {:?}\n",
            quoted(&keygen, "fingerprint"),
            quoted(&keygen, "endpoint_id")
        )
    });
    a.ok(&["cluster", "apply", &spec]);
    wait_until("c is enrolled", || {
        !c.ok(&["status"]).contains("waiting for enrollment")
    });
    a.ok(&["admin", "promote", "b", "--words-file", words_arg]);
    let spec = edit_spec(&a, "spec-m", |text| {
        text.replace("format = 1\n", "format = 1\napprovals = 2\n")
    });
    let out = a.ok(&["cluster", "apply", &spec]);
    assert!(out.contains("applied 1 log entry"), "{out}");
    wait_until("a hears b and c", || {
        let status = a.ok(&["status"]);
        let mut peers: Vec<&str> = field(&status, "peers: ").split(", ").collect();
        peers.sort_unstable();
        peers == ["b", "c"]
    });

    // One admin's apply of a grant becomes a proposal.
    let spec = edit_spec(&a, "spec-share", |text| {
        text.replace(
            "devices = [\"a\", \"b\"]",
            "devices = [\"a\", \"b\", \"c\"]",
        )
    });
    let out = a.ok(&["cluster", "apply", &spec]);
    let proposed = field(&out, "proposed ");
    let (id, rest) = proposed.split_once(':').unwrap();
    assert_eq!(
        rest,
        format!(" needs 1 more approval (cluster approve {id} on another admin)")
    );
    let listed = a.ok(&["cluster", "proposals"]);
    assert!(
        listed.contains(&format!("proposal {id} by a approvals=1/2 expires-in=")),
        "{listed}"
    );
    assert!(listed.contains("~ folder docs devices"), "{listed}");

    wait_until("b lists the proposal", || {
        b.ok(&["cluster", "proposals"]).contains(id)
    });
    assert_eq!(c.ok(&["cluster", "proposals"]), "no open proposals\n");
    let refused = c.fails(&["cluster", "approve", id]);
    assert!(refused.contains("no open proposal"), "{refused}");

    let approved = b.ok(&["cluster", "approve", id]);
    assert!(
        approved.contains("~ folder docs devices [\"a\", \"b\"] -> [\"a\", \"b\", \"c\"]"),
        "{approved}"
    );
    let applied = field(&approved, "approved; applied, head ");
    wait_until("the change reaches c", || head(&c) == applied);
    wait_until("a drops the applied proposal", || {
        a.ok(&["cluster", "proposals"]) == "no open proposals\n"
    });

    // The recovery words sign a change on their own.
    let spec = edit_spec(&a, "spec-words", |text| {
        text + "\n[[folder]]\nid = \"pics\"\ndevices = [\"a\"]\n"
    });
    let out = a.ok(&["cluster", "apply", &spec, "--words-file", words_arg]);
    assert!(out.contains("in place of 2 admin approvals"), "{out}");
    assert!(out.contains("applied 1 log entry"), "{out}");

    // Shorthand commands (`folder share`, `admin demote`, `device remove`) that become
    // proposals print the proposal only, never claiming the change already applied.
    let share = a.ok(&["folder", "share", "pics", "c"]);
    assert!(share.contains("proposed "), "{share}");
    assert!(!share.contains("shared folder pics"), "{share}");

    a.ok(&["admin", "promote", "c", "--words-file", words_arg]);
    wait_until("b sees three admins", || {
        b.ok(&["cluster", "status"]).contains("admins=a,b,c")
    });
    let demote = a.ok(&["admin", "demote", "c"]);
    assert!(demote.contains("proposed "), "{demote}");
    assert!(!demote.contains("is no longer an admin"), "{demote}");
    let remove = a.ok(&["device", "remove", "c"]);
    assert!(remove.contains("proposed "), "{remove}");
    assert!(!remove.contains("removed device c"), "{remove}");

    daemon_c.stop();
    daemon_b.stop();
    daemon_a.stop();
}
