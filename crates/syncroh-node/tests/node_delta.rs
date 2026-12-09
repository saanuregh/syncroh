// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-place delta (M4 decision 4) between running nodes: an edited file arrives as the groups
//! that changed, on `syncroh/3`; a device that speaks only `syncroh/2` still syncs, whole.
//! The transport-level cases (a file edited during the fetch, a bad outboard) are in
//! `protocol_delta.rs`.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::time::{Duration, Instant};

use node_support::*;
use syncroh_node::protocol::Version;

/// 256 groups of 64 KiB.
const SIZE: usize = 16 << 20;
const GROUP: usize = 64 << 10;

/// Deterministic bytes that do not compress (xorshift64*).
fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        out.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// `bytes` with the groups at `groups` replaced by other bytes.
fn edited(bytes: &[u8], groups: &[usize], seed: u64) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for group in groups {
        out[group * GROUP..(group + 1) * GROUP].copy_from_slice(&content(seed, GROUP));
    }
    out
}

/// UDP payload bytes the node's endpoint took in.
fn received(node: &Node) -> u64 {
    let socket = &node.endpoint().metrics().socket;
    socket.recv_data_ipv4.get() + socket.recv_data_ipv6.get()
}

/// Syncs `node` until `done` holds, or fails after [`WAIT`].
async fn sync_until(node: &Node, what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    loop {
        sync(node).await;
        if done() {
            return;
        }
        assert!(started.elapsed() < WAIT, "{what} never happened");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A and B share folder `f`; B speaks at most `b_newest`.
async fn two_nodes(seed: u8, b_newest: Version) -> (Device, Node, Device, Node) {
    let (a, b) = (Device::new("a", seed), Device::new("b", seed + 1));
    let cluster = Cluster::new(&[&a, &b], &[("f", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["f"]);
    b.write_config(&cluster.root_fp(), &["f"]);
    let node_a = a.start(&cluster).await.unwrap();
    let store = Store::open(b.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&cluster.entries()).unwrap();
    drop(store);
    let node_b = b
        .launch_with(|options| options.newest_protocol = b_newest)
        .await
        .unwrap();
    introduce(&a, &node_a, &b, &node_b);
    (a, node_a, b, node_b)
}

/// `from` writes `bytes` at `path`; `to` syncs until it holds them. Returns the bytes `to`
/// received meanwhile.
async fn send_file(
    (from, from_node): (&Device, &Node),
    (to, to_node): (&Device, &Node),
    path: &str,
    bytes: &[u8],
) -> u64 {
    let before = received(to_node);
    from.write("f", path, bytes);
    sync(from_node).await;
    sync_until(to_node, path, || {
        to.read("f", path).as_deref() == Some(bytes)
    })
    .await;
    received(to_node) - before
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_of_one_percent_fetches_about_that_much() {
    let (a, node_a, b, node_b) = two_nodes(81, Version::CURRENT).await;
    let first = content(7, SIZE);
    let rx = send_file((&a, &node_a), (&b, &node_b), "big.bin", &first).await;
    assert!(rx >= SIZE as u64, "the first copy took only {rx} bytes");

    // 3 of 256 groups (1.2%) change in place.
    let second = edited(&first, &[3, 100, 250], 9);
    let rx = send_file((&a, &node_a), (&b, &node_b), "big.bin", &second).await;
    let changed = 3 * GROUP as u64;
    assert!(
        rx < SIZE as u64 / 20,
        "received {rx} bytes for {changed} changed bytes of {SIZE}"
    );
    let path = NfcPath::parse("big.bin").unwrap();
    let entry = node_b.index_entry("f", &path).await.unwrap().unwrap();
    assert_eq!(entry.record.content, Some(blake3_of(&second)));

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

/// B stands in for a device from before `syncroh/3`: edits travel whole, both ways, and the
/// sessions run `syncroh/2`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_syncroh_2_peer_gets_whole_files_both_ways() {
    let (a, node_a, b, node_b) = two_nodes(83, Version::V2).await;
    let first = content(11, SIZE);
    send_file((&a, &node_a), (&b, &node_b), "big.bin", &first).await;

    let second = edited(&first, &[5], 12);
    let rx = send_file((&a, &node_a), (&b, &node_b), "big.bin", &second).await;
    assert!(rx >= SIZE as u64, "B received only {rx} bytes");

    let third = edited(&second, &[6], 13);
    let rx = send_file((&b, &node_b), (&a, &node_a), "big.bin", &third).await;
    assert!(rx >= SIZE as u64, "A received only {rx} bytes");

    // B's hellos announced version 2: it counts for 2 but not for 3.
    assert_eq!(node_a.all_members_support(2), Ok(()));
    assert_eq!(node_a.all_members_support(3), Err(vec!["b".to_owned()]));

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}
