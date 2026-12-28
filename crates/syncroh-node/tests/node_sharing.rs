// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Devices that fetch the same content at the same time share it: each serves the pieces it has,
//! so one source sends little more than one copy, and an edit still arrives as what changed.
//! The transport-level cases are in `protocol_partial.rs`.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::time::{Duration, Instant};

use node_support::*;

const FOLDER: &str = "f";
/// 16 pieces.
const SIZE: usize = 16 << 20;
const MIB: u64 = 1 << 20;
/// How long a source that has to send a whole copy sleeps at a time: at [`STALL`] that takes more
/// than a minute on the macOS runners.
const SOURCE_STALL: Duration = Duration::from_millis(50);
/// How long receivers may take when all they get comes from a slowed source. The macOS runners
/// need up to 46 s for a whole copy.
const SOURCE_WAIT: Duration = Duration::from_secs(180);

type Files = Vec<(String, Vec<u8>)>;

/// Two devices fetch `files` from one slow source at the same time, and end up with them; all
/// three held `earlier` before. Fails when one takes longer than `limit`. Returns how many times
/// over the source sent the files.
async fn copies_a_slow_source_sends(
    seed: u8,
    limit: Duration,
    earlier: &Files,
    files: &Files,
) -> f64 {
    let mut devices = [
        Device::new("a", seed),
        Device::new("b", seed + 1),
        Device::new("c", seed + 2),
    ];
    // Devices ask their peers in this order, so each receiver asks the other one first.
    devices.sort_by_key(Device::fp);
    let all: Vec<&Device> = devices.iter().collect();
    let [b, c, a] = &devices;
    let cluster = Cluster::new(&all, &[(FOLDER, &all)]);
    let write = |files: &Files| {
        for (path, bytes) in files {
            a.write(FOLDER, path, bytes);
        }
    };
    let holds = |device: &Device, files: &Files| {
        files
            .iter()
            .all(|(path, bytes)| device.read(FOLDER, path).as_deref() == Some(&bytes[..]))
    };
    a.write_config(&cluster.root_fp(), &[FOLDER]);
    write(earlier);
    let source = SlowNode::start(a, &cluster, SOURCE_STALL).await;
    let mut receivers = Vec::new();
    for device in [b, c] {
        device.write_config(&cluster.root_fp(), &[]);
        let node = device.start(&cluster).await.unwrap();
        introduce(device, &node, a, &source.node);
        receivers.push(node);
    }
    let [node_b, node_c] = &receivers[..] else {
        unreachable!("two receivers");
    };
    introduce(b, node_b, c, node_c);
    let add_folder = async || {
        for (device, node) in [(b, node_b), (c, node_c)] {
            wait_connected(node, 1).await;
            let folder = FolderConfig::new(FOLDER, device.folder(FOLDER));
            node.add_folder(folder).await.unwrap();
        }
    };
    let receive = async |files: &Files| {
        tokio::join!(
            sync_until_within(node_b, "B's copy", limit, || holds(b, files)),
            sync_until_within(node_c, "C's copy", limit, || holds(c, files)),
        );
    };
    if !earlier.is_empty() {
        add_folder().await;
        receive(earlier).await;
    }
    write(files);
    let before = sent(&source.node);
    sync(&source.node).await;
    source.set_slow(true);
    if earlier.is_empty() {
        add_folder().await;
    }
    receive(files).await;
    let sent = sent(&source.node) - before;
    stop_all(receivers).await;
    source.stop().await;
    let size: usize = files.iter().map(|(_, bytes)| bytes.len()).sum();
    let copies = sent as f64 / size as f64;
    println!("the source sent {copies:.2} copies");
    copies
}

/// Devices still fetching a file give each other the pieces they already have, so the source
/// sends little more than one copy for two receivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receivers_of_a_large_file_share_its_pieces() {
    let files = vec![("big.bin".to_owned(), content(6, 3 * SIZE))];
    let copies = copies_a_slow_source_sends(171, SOURCE_WAIT, &vec![], &files).await;
    assert!(copies < 1.6, "the source sent {copies:.2} copies");
}

/// The same for many files of one piece each that appear while everyone is connected: the
/// receivers take different files from the source and the rest from each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receivers_of_many_small_files_share_them() {
    let files: Files = (0..64)
        .map(|i| (format!("small-{i}.bin"), content(200 + i, 512 << 10)))
        .collect();
    let earlier = vec![("first.txt".to_owned(), b"first".to_vec())];
    let copies = copies_a_slow_source_sends(181, SOURCE_WAIT, &earlier, &files).await;
    assert!(copies < 1.6, "the source sent {copies:.2} copies");
}

/// C answers that it does not hold the file, since it does not run the folder yet, and then the
/// only holder B knows goes away. When C fetches the file from another holder, B takes it from
/// C, though C told it otherwise before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_lacked_the_file_gives_it_later() {
    let [a, b, c, d] = [("a", 201), ("b", 202), ("c", 203), ("d", 204)]
        .map(|(name, seed)| Device::new(name, seed));
    let all = [&a, &b, &c, &d];
    let cluster = Cluster::new(&all, &[(FOLDER, &all)]);
    for device in [&a, &b, &d] {
        device.write_config(&cluster.root_fp(), &[FOLDER]);
    }
    c.write_config(&cluster.root_fp(), &[]);
    let big = content(8, SIZE);
    a.write(FOLDER, "big.bin", &big);
    let holds = |device: &Device| device.read(FOLDER, "big.bin").as_deref() == Some(&big[..]);
    let source = SlowNode::start(&a, &cluster, STALL).await;
    let node_d = d.start(&cluster).await.unwrap();
    introduce(&d, &node_d, &a, &source.node);
    sync_until(&node_d, "D's copy", || holds(&d)).await;

    let node_b = b.start(&cluster).await.unwrap();
    let node_c = c.start(&cluster).await.unwrap();
    introduce(&b, &node_b, &c, &node_c);
    wait_connected(&node_b, 1).await;
    source.set_slow(true);
    let before = sent(&source.node);
    introduce(&b, &node_b, &a, &source.node);
    let started = Instant::now();
    while sent(&source.node) - before < 2 * MIB {
        assert!(started.elapsed() < WAIT, "the source never served");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    source.node.endpoint().close().await;
    source.stop().await;
    assert!(!holds(&b), "the source served the whole file already");

    introduce(&c, &node_c, &d, &node_d);
    let folder = FolderConfig::new(FOLDER, c.folder(FOLDER));
    node_c.add_folder(folder).await.unwrap();
    sync_until(&node_c, "C's copy", || holds(&c)).await;
    let started = Instant::now();
    while !holds(&b) {
        assert!(started.elapsed() < WAIT / 3, "B never asked C again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop_all([node_b, node_c, node_d]).await;
}

/// Two devices that hold the older version of an edited file both receive only what changed,
/// though each first asks the other, which cannot tell it what that is yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_reaches_two_devices_as_what_changed() {
    let older = content(7, 3 * SIZE);
    let mut newer = older.clone();
    for byte in newer.iter_mut().skip(5 << 20).step_by(8 << 20) {
        *byte ^= 0xff;
    }
    let file = |bytes| vec![("big.bin".to_owned(), bytes)];
    let copies = copies_a_slow_source_sends(191, WAIT, &file(older), &file(newer)).await;
    assert!(copies < 0.2, "the source sent {copies:.2} copies");
}

/// B reaches only C, and both hold the older version of a file edited on A. While C still
/// fetches the changes from a slow A, it already tells B what changed, so B takes no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_crosses_a_chain_as_what_changed() {
    let [a, b, c] = [("a", 211), ("b", 212), ("c", 213)].map(|(n, seed)| Device::new(n, seed));
    let all = [&a, &b, &c];
    let cluster = Cluster::new(&all, &[(FOLDER, &all)]);
    for device in all {
        device.write_config(&cluster.root_fp(), &[FOLDER]);
    }
    let older = content(9, 3 * SIZE);
    let mut newer = older.clone();
    // Two of the 16 groups of every piece, so that C needs many requests for them.
    for byte in newer.iter_mut().step_by(512 << 10) {
        *byte ^= 0xff;
    }
    let holds =
        |device: &Device, bytes: &[u8]| device.read(FOLDER, "big.bin").as_deref() == Some(bytes);
    a.write(FOLDER, "big.bin", &older);
    let source = SlowNode::start(&a, &cluster, STALL).await;
    let node_b = b.start(&cluster).await.unwrap();
    let node_c = c.start(&cluster).await.unwrap();
    introduce(&c, &node_c, &a, &source.node);
    introduce(&b, &node_b, &c, &node_c);
    sync_until(&node_c, "C's older copy", || holds(&c, &older)).await;
    sync_until(&node_b, "B's older copy", || holds(&b, &older)).await;

    a.write(FOLDER, "big.bin", &newer);
    sync(&source.node).await;
    source.set_slow(true);
    let before = sent(&node_c);
    tokio::join!(
        sync_until_within(&node_c, "C's copy", SOURCE_WAIT, || holds(&c, &newer)),
        sync_until_within(&node_b, "B's copy", SOURCE_WAIT, || holds(&b, &newer)),
    );
    let sent = sent(&node_c) - before;
    stop_all([node_b, node_c]).await;
    source.stop().await;
    // 6 MiB changed.
    assert!(sent < 12 * MIB, "C sent {sent} bytes");
}
