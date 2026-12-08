// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log snapshots between nodes (plan M2 decisions 13, 14): an admin's snapshot prunes every
//! peer that holds its head, a new device enrolls from a pruned peer, and a pruned node
//! restarts from its snapshot.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use node_support::*;
use syncroh_node::node::ApplyOutcome;
use syncroh_node::syncroh_core::log::Accepted;

async fn wait_for_start(node: &Node, start: LogHash) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while node.log().await.map(|log| log.start_hash()).ok() != Some(start) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the log did not start from the snapshot in time"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_enrolls_from_a_peer_that_pruned() {
    let (a, b, n) = (
        Device::new("a", 91),
        Device::new("b", 92),
        Device::new("n", 93),
    );
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member()],
        &[("photos", &["a", "b"])],
        &[("a", &a)],
    );
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    sync(&node_a).await;

    // a's snapshot, signed by the root, prunes a at once and b once it arrives.
    let plan = node_a.snapshot_plan().await.unwrap();
    assert_eq!(plan.root, cluster.root_fp());
    let mut snapshot = plan.entry;
    snapshot.sign(&cluster.root).unwrap();
    let mut forged = snapshot.clone();
    forged.signatures = Default::default();
    forged.sign(&a.keys().signing_key().unwrap()).unwrap();
    assert!(node_a.apply_snapshot(forged).await.is_err());
    assert_eq!(node_a.apply_snapshot(snapshot.clone()).await.unwrap(), 3);
    let start = snapshot.hash().unwrap();
    assert_eq!(node_a.log().await.unwrap().start_hash(), start);
    wait_for_start(&node_b, start).await;
    assert!(node_b.status().await.unwrap().enrolled);

    // The log goes on after the snapshot: a adds n.
    let head = node_a.log().await.unwrap().head();
    let mut next = spec(
        head,
        &[a.member(), b.member(), n.member()],
        &[("photos", &["a", "b", "n"])],
        &["a"],
    );
    next.min_version = 2;
    let added = node_a.apply_spec(next).await.unwrap().hash().unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while node_b.log().await.unwrap().head() != added {
        assert!(
            tokio::time::Instant::now() < deadline,
            "b lacks the new head"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // n enrolls by dialing b, which holds only the snapshot and the entry after it.
    let port = node_b
        .endpoint()
        .addr()
        .ip_addrs()
        .find(|addr| addr.is_ipv4())
        .expect("b binds an IPv4 address")
        .port();
    let text = n.config_text(&cluster.root_fp(), &["photos"], "")
        + &format!(
            "\n[network.addresses]\n{:?} = [\"127.0.0.1:{port}\"]\n",
            node_b.endpoint_id().to_string()
        );
    std::fs::write(n.config_path(), text).unwrap();
    let node_n = n.launch().await.unwrap();
    wait_for_start(&node_n, start).await;
    b.write("photos", "after.txt", b"pruned and syncing");
    sync(&node_b).await;
    sync(&node_n).await;
    assert_eq!(
        n.read("photos", "after.txt").as_deref(),
        Some(&b"pruned and syncing"[..])
    );

    // A pruned node restarts from its snapshot; vacuum then deletes the archive.
    node_b.stop().await.unwrap();
    let node_b = b.launch().await.unwrap();
    let log = node_b.log().await.unwrap();
    assert_eq!(log.start_hash(), start);
    assert_eq!(log.entries().count(), 2);
    assert_eq!(node_b.vacuum_store().await.unwrap(), 3);
    assert_eq!(node_a.vacuum_store().await.unwrap(), 3);
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
    node_n.stop().await.unwrap();
}

/// b, apart from a, applies a change on the head a then snapshots: a refuses it as a late
/// entry and freezes cluster changes, until `cluster apply` on a merges it away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_merge_resolves_a_late_entry_freeze() {
    let (a, b) = (Device::new("a", 94), Device::new("b", 95));
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member()],
        &[("photos", &["a", "b"])],
        &[("a", &a), ("b", &b)],
    );
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    sync(&node_a).await;
    node_b.stop().await.unwrap();

    // While b is down, b's admin key signs a change on the pruned head into b's store.
    let store = Store::open(b.state_dir().join("index.redb")).unwrap();
    let stored = Log::verify_from_root(&cluster.root_fp(), &store.log_entries().unwrap()).unwrap();
    let mut grant = stored.head_spec();
    let mut music = grant.folders[0].clone();
    music.id = "music".to_owned();
    grant.folders.push(music);
    let mut late = Entry::new(stored.head(), EntryBody::SpecUpdate { spec: grant });
    late.sign(&b.keys().signing_key().unwrap()).unwrap();
    store.put_log_entries(std::slice::from_ref(&late)).unwrap();
    drop(store);

    let mut snapshot = node_a.snapshot_plan().await.unwrap().entry;
    snapshot.sign(&cluster.root).unwrap();
    node_a.apply_snapshot(snapshot).await.unwrap();

    let node_b = b.launch().await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    let deadline = tokio::time::Instant::now() + WAIT;
    while !node_a.history_conflict() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a did not refuse b's entry"
        );
        sync(&node_a).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mut next = node_a.log().await.unwrap().head_spec();
    assert!(node_a.apply_spec(next.clone()).await.is_err());

    next.folders[0].devices.retain(|name| name == "a");
    let merged = match node_a.apply_or_merge(next).await.unwrap() {
        ApplyOutcome::Applied(entry) => entry,
        other => panic!("not applied: {other:?}"),
    };
    assert!(matches!(merged.body, EntryBody::Merge { other_parent, .. }
        if other_parent == late.hash().unwrap()));
    assert!(!node_a.history_conflict());
    let head = merged.hash().unwrap();
    while node_b.log().await.unwrap().head() != head || node_b.log().await.unwrap().fork().is_some()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "b did not take the merge"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

/// Every rebuild of the log from the store knows what this device archived: a copy of an
/// archived entry is known there, not a late entry the log cannot place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stored_log_knows_archived_entries() {
    let a = Device::new("a", 96);
    let cluster = Cluster::with_admins(1, &[a.member()], &[("photos", &["a"])], &[("a", &a)]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let node = a.start(&cluster).await.unwrap();
    let archived = cluster.entries().pop().unwrap();
    let mut next = node.log().await.unwrap().head_spec();
    next.min_version = 2;
    node.apply_spec(next).await.unwrap();

    let mut snapshot = node.snapshot_plan().await.unwrap().entry;
    snapshot.sign(&cluster.root).unwrap();
    assert_eq!(node.apply_snapshot(snapshot.clone()).await.unwrap(), 4);
    let mut log = node.log().await.unwrap();
    assert_eq!(log.start_hash(), snapshot.hash().unwrap());
    assert_eq!(log.accept(archived).unwrap(), Accepted::AlreadyKnown);
    node.stop().await.unwrap();
}
