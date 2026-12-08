// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `cluster snapshot` end to end (plan M2 decisions 13, 14): the recovery words sign it, the
//! daemon archives the entries before it, a restart reads the log from it, and `store vacuum`
//! deletes the archive.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use cli_support::*;

#[test]
fn snapshot_prunes_the_log_until_vacuum() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();

    let wrong = a.path("wrong-words.txt");
    write_words(&wrong, 9);
    let refused = a.fails(&[
        "cluster",
        "snapshot",
        "--words-file",
        wrong.to_str().unwrap(),
    ]);
    assert!(
        refused.contains("not the cluster's current root"),
        "{refused}"
    );

    let words = a.path("words.txt");
    let out = a.ok(&[
        "cluster",
        "snapshot",
        "--words-file",
        words.to_str().unwrap(),
    ]);
    assert!(out.contains("log entries archived"), "{out}");
    let head = field(&out, "snapshot ")
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let status = a.ok(&["cluster", "status"]);
    assert!(status.contains(&head), "{status}");
    assert!(!a.ok(&["status"]).contains("cluster snapshot"));

    daemon.stop();
    let daemon = a.start();
    let status = a.ok(&["cluster", "status"]);
    assert!(status.contains(&head), "{status}");
    let vacuumed = a.ok(&["store", "vacuum"]);
    assert!(vacuumed.contains("removed 3 archived rows"), "{vacuumed}");
    let again = a.fails(&[
        "cluster",
        "snapshot",
        "--words-file",
        words.to_str().unwrap(),
    ]);
    assert!(again.contains("nothing to prune"), "{again}");
    daemon.stop();
}
