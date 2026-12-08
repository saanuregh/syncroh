// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh device invite` and `syncroh device join` between two daemons on localhost with
//! relays and mDNS off: the link carries the addresses.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::fs;

use cli_support::*;

#[test]
fn invite_then_join_with_the_link_enrolls_and_syncs() {
    let (a, b) = (Device::new("a"), Device::new("b"));
    a.write_config(None, &[], None);
    let root = a.init(7);
    b.write_config(None, &[], None);
    let _daemon_a = a.start();
    let _daemon_b = b.start();
    let status = b.ok(&["status"]);
    assert!(status.contains("not in a cluster"), "{status}");

    a.ok(&["folder", "add", "docs", a.folder("docs").to_str().unwrap()]);
    let refused = a.fails(&["device", "invite", "b", "--folder", "nope"]);
    assert!(refused.contains("\"nope\""), "{refused}");
    let invite = a.ok(&["device", "invite", "b", "--folder", "docs"]);
    let link = field(&invite, "link:  ").trim().to_owned();
    assert!(link.starts_with("syncroh://join?"), "{invite}");
    assert!(invite.contains(&format!("root:  {root}")), "{invite}");
    let word_rows: Vec<&str> = invite
        .lines()
        .skip_while(|line| !line.starts_with("words: "))
        .take(3)
        .collect();
    assert_eq!(word_rows.len(), 3, "{invite}");
    for row in &word_rows {
        let words = row.trim_start_matches("words: ").split_whitespace().count();
        assert_eq!(words, 4, "{invite}");
    }
    assert!(
        invite.contains('\u{2580}') || invite.contains('\u{2584}'),
        "no QR code in:\n{invite}"
    );
    assert!(invite.contains("expires in 10 minutes"), "{invite}");

    let joined = b.ok(&["device", "join", &link]);
    assert!(
        joined.contains(&format!("joined the cluster with root {root}")),
        "{joined}"
    );
    let config = fs::read_to_string(b.config_path()).unwrap();
    assert!(config.contains(&format!("root = \"{root}\"")), "{config}");
    let again = b.fails(&["device", "join", &link]);
    assert!(again.contains("already in a cluster"), "{again}");

    wait_until("b is enrolled", || {
        let status = b.ok(&["status"]);
        !status.contains("waiting for enrollment") && !status.contains("not in a cluster")
    });
    assert!(a.ok(&["device", "list"]).contains("b "));
    b.ok(&["folder", "add", "docs", b.folder("docs").to_str().unwrap()]);
    fs::write(a.folder("docs").join("hello.txt"), "from a").unwrap();
    wait_until("the file reaches b", || {
        a.run(&["sync"]);
        b.run(&["sync"]);
        fs::read_to_string(b.folder("docs").join("hello.txt")).is_ok_and(|text| text == "from a")
    });
}

#[test]
fn join_checks_its_input_before_asking_the_daemon() {
    let b = Device::new("b");
    b.write_config(None, &[], None);
    let _daemon_b = b.start();
    let refused = b.fails(&["device", "join", "syncroh://join?s=aa"]);
    assert!(refused.contains("invite link"), "{refused}");
    let refused = b.fails(&["device", "join", "--words"]);
    assert!(refused.contains("terminal"), "{refused}");
    let refused = b.fails(&["device", "join"]);
    assert!(refused.contains("--words"), "{refused}");
}
