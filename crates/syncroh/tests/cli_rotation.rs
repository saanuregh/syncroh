// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `root rotate` end to end (plan M2 decisions 7-9): the cluster keeps syncing, a device still
//! pinned to the old root warns and can still promote with the new words, and a new device
//! pinned to the new root enrolls.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::fs;

use cli_support::*;

fn root_line(config: &str, key: &str) -> String {
    let in_cluster = config.split("[cluster]").nth(1).expect("a [cluster] table");
    quoted(in_cluster, key)
}

#[test]
fn rotated_root_keeps_syncing_and_enrolls_new_devices() {
    let Pair {
        a,
        b,
        daemon_a,
        daemon_b,
    } = Pair::start();
    let old_root = root_line(&fs::read_to_string(a.config_path()).unwrap(), "root");
    wait_until("a hears b's protocol", || {
        a.ok(&["status"]).contains("peers: b")
    });

    let new_words = a.path("new-words.txt");
    write_words(&new_words, 8);
    let words = a.path("words.txt");
    let out = a.ok(&[
        "root",
        "rotate",
        "--words-file",
        words.to_str().unwrap(),
        "--new-words-file",
        new_words.to_str().unwrap(),
    ]);
    assert!(out.contains("applied 1 log entry"), "{out}");
    let new_root = field(&out, "root rotated to ").to_owned();
    assert_ne!(new_root, old_root);
    let config = fs::read_to_string(a.config_path()).unwrap();
    assert_eq!(root_line(&config, "root"), new_root, "{config}");
    assert_eq!(root_line(&config, "id"), old_root, "{config}");
    assert!(config.starts_with("# test device"), "{config}");

    // The old words no longer sign: they are not the head's root.
    let again = a.fails(&[
        "root",
        "rotate",
        "--words-file",
        words.to_str().unwrap(),
        "--new-words-file",
        new_words.to_str().unwrap(),
    ]);
    assert!(again.contains("not the cluster's current root"), "{again}");

    fs::write(a.folder("docs").join("after.txt"), b"rotated").unwrap();
    wait_until("b receives a file written after the rotation", || {
        fs::read(b.folder("docs").join("after.txt")).is_ok_and(|bytes| bytes == b"rotated")
    });
    let warning = format!(
        "warning: root rotated; update [cluster] root to {new_root} (until then a leaked old \
         root could still disrupt this device)"
    );
    wait_until("b, pinned to the old root, warns", || {
        b.ok(&["status"]).contains(&warning)
    });
    // New certificates need the head's root, also on a device still pinned to the old one.
    let b_words = b.path("new-words.txt");
    write_words(&b_words, 8);
    let promoted = b.ok(&[
        "admin",
        "promote",
        "b",
        "--words-file",
        b_words.to_str().unwrap(),
    ]);
    assert!(promoted.contains("b is now an admin"), "{promoted}");

    fs::write(b.folder("docs").join("back.txt"), b"from b").unwrap();
    wait_until("a receives b's file", || {
        fs::read(a.folder("docs").join("back.txt")).is_ok_and(|bytes| bytes == b"from b")
    });

    daemon_a.stop();
    let daemon_a = a.start();
    assert!(!a.ok(&["status"]).contains("root rotated"));

    // A new device pins the new root and names the cluster ID to enroll.
    let c = Device::new("c");
    let c_key = c.path("c.key");
    let keygen = a.ok(&["device", "keygen", c_key.to_str().unwrap(), "--name", "c"]);
    let (_, a_endpoint) = a.key();
    c.write_config(Some(&c_key), &[(&a_endpoint, a.port)], Some(&new_root));
    let text = fs::read_to_string(c.config_path()).unwrap().replace(
        &format!("root = {new_root:?}\n"),
        &format!("root = {new_root:?}\nid = {old_root:?}\n"),
    );
    fs::write(c.config_path(), text).unwrap();
    let daemon_c = c.start();
    assert!(c.ok(&["status"]).contains("waiting for enrollment"));

    let spec = a.path("spec-c");
    a.ok(&["cluster", "export", spec.to_str().unwrap()]);
    let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    assert!(text.contains("min_version = 2"), "{text}");
    text += &format!(
        "\n[[device]]\nname = \"c\"\nfingerprint = {:?}\nendpoint_id = {:?}\n",
        quoted(&keygen, "fingerprint"),
        quoted(&keygen, "endpoint_id")
    );
    fs::write(spec.join("cluster.toml"), text).unwrap();
    a.ok(&["cluster", "apply", spec.to_str().unwrap()]);
    wait_until("c enrolls from the new root", || {
        !c.ok(&["status"]).contains("waiting for enrollment")
    });
    assert!(!c.ok(&["status"]).contains("root rotated"));

    daemon_c.stop();
    daemon_b.stop();
    daemon_a.stop();
}

/// Once a device holds a log, its cluster ID is the log's genesis root; a `cluster.id` that
/// names another cluster stops the daemon, naming both.
#[test]
fn configured_cluster_id_must_match_the_log() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    let root = a.init(7);
    let other = format!("sha384:{}", "ab".repeat(48));
    let config = fs::read_to_string(a.config_path())
        .unwrap()
        .replace(&format!("id = {root:?}"), &format!("id = {other:?}"));
    fs::write(a.config_path(), config).unwrap();
    let error = a.fails(&["run"]);
    assert!(error.contains(&other), "{error}");
    assert!(error.contains(&root), "{error}");
}

/// The first entry that needs protocol 2 waits until every member has announced it: here `c`
/// is listed but never ran.
#[test]
fn version_two_entries_wait_for_every_member() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    let c_key = a.path("c.key");
    let keygen = a.ok(&["device", "keygen", c_key.to_str().unwrap(), "--name", "c"]);
    let spec = a.path("spec");
    a.ok(&["cluster", "export", spec.to_str().unwrap()]);
    let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    text += &format!(
        "\n[[device]]\nname = \"c\"\nfingerprint = {:?}\nendpoint_id = {:?}\n",
        quoted(&keygen, "fingerprint"),
        quoted(&keygen, "endpoint_id")
    );
    fs::write(spec.join("cluster.toml"), &text).unwrap();
    a.ok(&["cluster", "apply", spec.to_str().unwrap()]);

    let new_words = a.path("new-words.txt");
    write_words(&new_words, 8);
    let words = a.path("words.txt");
    let refused = a.fails(&[
        "root",
        "rotate",
        "--words-file",
        words.to_str().unwrap(),
        "--new-words-file",
        new_words.to_str().unwrap(),
    ]);
    assert!(
        refused.contains("every member must run protocol 2 first; upgrade c"),
        "{refused}"
    );

    a.ok(&["cluster", "diff", spec.to_str().unwrap()]);
    let raised = fs::read_to_string(spec.join("cluster.toml"))
        .unwrap()
        .replace("format = 1\n", "format = 1\nmin_version = 2\n");
    fs::write(spec.join("cluster.toml"), raised).unwrap();
    let diff = a.ok(&["cluster", "diff", spec.to_str().unwrap()]);
    assert!(diff.contains("~ min_version 1 -> 2"), "{diff}");
    let refused = a.fails(&["cluster", "apply", spec.to_str().unwrap()]);
    assert!(refused.contains("upgrade c"), "{refused}");
    daemon.stop();
}
