// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed acknowledgements between running nodes (plan M2 decision 3): relayed across a chain
//! a - b - c where a and c never connect, and dropped for a member the spec removes.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::time::Instant;

use node_support::*;

async fn acked_by(node: &Node, acker: Fingerprint, author: Fingerprint, at_least: u64) -> bool {
    node.folder_acks("photos")
        .await
        .unwrap()
        .iter()
        .filter(|ack| ack.acker == acker)
        .flat_map(|ack| &ack.progress)
        .any(|progress| progress.author == author && progress.next_seq >= at_least)
}

async fn eventually(what: &str, node: &Node, acker: Fingerprint, author: Fingerprint, at: u64) {
    let deadline = Instant::now() + WAIT;
    while !acked_by(node, acker, author, at).await {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acks_are_relayed_along_a_chain_and_dropped_for_removed_members() {
    let (a, b, c) = (
        Device::new("a", 81),
        Device::new("b", 82),
        Device::new("c", 83),
    );
    let members = [a.member(), b.member(), c.member()];
    let cluster = Cluster::with_admins(1, &members, &[("photos", &["a", "b", "c"])], &[("a", &a)]);
    for device in [&a, &b, &c] {
        device.write_config(&cluster.root_fp(), &["photos"]);
    }
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    let node_c = c.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    introduce(&b, &node_b, &c, &node_c);

    a.write("photos", "hello.txt", b"from a");
    sync(&node_a).await;
    sync(&node_b).await;
    sync(&node_c).await;
    assert_eq!(
        c.read("photos", "hello.txt").as_deref(),
        Some(&b"from a"[..])
    );

    // c committed a's record (a's sequence 1), and a hears it through b; c hears a's own.
    eventually(
        "a has c's acknowledgement of a's record",
        &node_a,
        c.fp(),
        a.fp(),
        2,
    )
    .await;
    eventually("c has a's acknowledgement", &node_c, a.fp(), a.fp(), 2).await;
    let status = node_a.status().await.unwrap();
    assert!(
        status.peers.iter().all(|peer| peer.device != c.fp()),
        "a and c must not connect"
    );
    let heard = node_a.folder_acks("photos").await.unwrap();
    let from_c = heard.iter().find(|ack| ack.acker == c.fp()).unwrap();
    assert_eq!(from_c.latest.acker, c.fp());
    assert!(from_c.heard_s > 0);

    // a removes c from the folder: a drops c's acknowledgements from its store.
    let mut next = node_a.log().await.unwrap().head_spec();
    next.folders[0].devices.retain(|name| name != "c");
    node_a.apply_spec(next).await.unwrap();
    node_a.stop().await.unwrap();
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    let stored = store.folder_acks("photos").unwrap();
    assert!(stored.iter().any(|ack| ack.acker == b.fp()), "{stored:?}");
    assert!(stored.iter().all(|ack| ack.acker != c.fp()), "{stored:?}");
    drop(store);

    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
}
