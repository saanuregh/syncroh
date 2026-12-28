// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pausing a whole device, and the overview the web UI, the tray and the phone apps show.

mod node_support;

use std::sync::Arc;
use std::time::Duration;

use node_support::*;
use syncroh_node::api::{self, Command, Event, Health, NeedKind, Overview, Reply};
use syncroh_node::syncroh_core::spec::FolderEntry;

const PAUSE: Command = Command::SetPaused { paused: true };
const CONTINUE: Command = Command::SetPaused { paused: false };

async fn overview(node: &Arc<Node>) -> Overview {
    match api::handle(node, Command::Overview).await.unwrap() {
        Reply::Overview(overview) => overview,
        other => panic!("unexpected {other:?}"),
    }
}

async fn stop(node: Arc<Node>) {
    let node = Arc::try_unwrap(node).unwrap_or_else(|_| panic!("the node is still shared"));
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_device_neither_sends_nor_fetches_and_stays_paused_after_a_restart() {
    let (a, b) = (Device::new("a", 1), Device::new("b", 2));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = Arc::new(a.start(&cluster).await.unwrap());
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    a.save("photos", "before.txt", b"before");
    sync(&node_a).await;
    sync(&node_b).await;
    assert_eq!(b.read("photos", "before.txt").unwrap(), b"before");

    let mut events = node_a.subscribe();
    api::handle(&node_a, PAUSE).await.unwrap();
    while events.recv().await.unwrap() != Event::Paused {}
    assert!(matches!(node_a.sync_once().await, Err(NodeError::Paused)));
    let shown = overview(&node_a).await;
    assert!(shown.paused);
    assert_eq!(shown.state.health, Health::Paused);
    assert_eq!(shown.folders[0].state.health, Health::Paused);
    assert!(shown.needs.is_empty(), "{:?}", shown.needs);

    a.save("photos", "from-a.txt", b"a");
    b.save("photos", "from-b.txt", b"b");
    std::fs::remove_file(b.folder("photos").join("before.txt")).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), node_b.sync_once()).await;
    assert_eq!(b.read("photos", "from-a.txt"), None);
    assert_eq!(a.read("photos", "from-b.txt"), None);
    assert_eq!(a.read("photos", "before.txt").unwrap(), b"before");

    stop(node_a).await;
    let node_a = Arc::new(a.launch().await.unwrap());
    introduce(&a, &node_a, &b, &node_b);
    assert!(
        overview(&node_a).await.paused,
        "still paused after a restart"
    );

    api::handle(&node_a, CONTINUE).await.unwrap();
    sync(&node_a).await;
    sync(&node_b).await;
    sync(&node_a).await;
    assert_eq!(b.read("photos", "from-a.txt").unwrap(), b"a");
    assert_eq!(a.read("photos", "from-b.txt").unwrap(), b"b");
    assert_eq!(a.read("photos", "before.txt"), None);
    assert!(!overview(&node_a).await.paused);
    stop(node_a).await;
    node_b.stop().await.unwrap();
}

/// A removed device must lose access also at a member that is paused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_to_the_cluster_arrives_while_paused() {
    let (a, b, c) = (
        Device::new("a", 3),
        Device::new("b", 4),
        Device::new("c", 5),
    );
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member(), c.member()],
        &[("photos", &["a", "b", "c"])],
        &[("a", &a)],
    );
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = Arc::new(a.start(&cluster).await.unwrap());
    let node_b = Arc::new(b.start(&cluster).await.unwrap());
    introduce(&a, &node_a, &b, &node_b);
    sync(&node_a).await;
    api::handle(&node_b, PAUSE).await.unwrap();
    let name = "c".to_owned();
    api::handle(&node_a, Command::DeviceRemove { name })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while node_b
        .log()
        .await
        .unwrap()
        .head_spec()
        .device("c")
        .is_some()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "c is still a member at b"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop(node_a).await;
    stop(node_b).await;
}

/// The state shown for the device is the worst that is true of it, and what waits for the
/// user is listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overview_names_the_worst_state() {
    let (a, b) = (Device::new("a", 6), Device::new("b", 7));
    let cluster = Cluster::new(&[&a, &b], &[("notes", &[&a, &b]), ("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["notes", "photos"]);
    let node = Arc::new(a.start(&cluster).await.unwrap());
    sync(&node).await;
    let shown = overview(&node).await;
    assert_eq!(shown.state.health, Health::Offline, "{shown:?}");
    assert_eq!((shown.others, shown.others_online), (1, 0));
    stop(node).await;

    std::fs::remove_dir_all(a.folder("photos").join(".syncroh")).unwrap();
    let node = Arc::new(a.launch().await.unwrap());
    let shown = overview(&node).await;
    assert_eq!(shown.needs.len(), 1, "{shown:?}");
    assert_eq!(shown.needs[0].subject, "photos");
    assert!(matches!(
        shown.needs[0].kind,
        NeedKind::Folder | NeedKind::BrokenFolder
    ));
    assert!(shown.state.health <= Health::NeedsYou, "{shown:?}");
    stop(node).await;
}

/// A folder shared with this device, by name or through a group, is offered until it is added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overview_offers_shared_folders_this_device_has_not_added() {
    let (a, b) = (Device::new("a", 8), Device::new("b", 9));
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member()],
        &[("notes", &["a", "b"]), ("b-only", &["b"])],
        &[("a", &a)],
    );
    a.write_config(&cluster.root_fp(), &[]);
    let node = Arc::new(a.start(&cluster).await.unwrap());
    assert_eq!(overview(&node).await.offered, ["notes"]);

    let mut spec = node.log().await.unwrap().head_spec();
    for device in &mut spec.devices {
        if device.name == "a" {
            device.groups.push("phones".to_owned());
        }
    }
    spec.folders.push(FolderEntry {
        id: "photos".to_owned(),
        devices: vec!["b".to_owned()],
        groups: vec!["phones".to_owned()],
        receive_only: Vec::new(),
        send_only: Vec::new(),
    });
    node.apply_spec(spec).await.unwrap();
    assert_eq!(overview(&node).await.offered, ["notes", "photos"]);

    node.add_folder(FolderConfig::new("photos", a.dir.path().join("photos")))
        .await
        .unwrap();
    assert_eq!(overview(&node).await.offered, ["notes"]);
    stop(node).await;
}
