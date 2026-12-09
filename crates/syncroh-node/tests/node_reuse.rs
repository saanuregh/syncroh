// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whole-file reuse (M4 decision 3): content a device already holds, at another path, in
//! another folder or in the trash, is copied locally instead of fetched, and every copy is
//! re-hashed before use.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use node_support::*;

const SIZE: usize = 8 << 20;
/// Far below [`SIZE`]: batches, hellos and QUIC overhead, but no content.
const SMALL_RX: u64 = 1 << 20;

/// Deterministic bytes that do not compress (xorshift64*).
fn content(seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(SIZE);
    while out.len() < SIZE {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        out.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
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

async fn two_nodes(seed: u8, folders: &[&str]) -> (Device, Node, Device, Node) {
    let (a, b) = (Device::new("a", seed), Device::new("b", seed + 1));
    let both = [&a, &b];
    let shared: Vec<(&str, &[&Device])> = folders.iter().map(|id| (*id, &both[..])).collect();
    let cluster = Cluster::new(&[&a, &b], &shared);
    a.write_config(&cluster.root_fp(), folders);
    b.write_config(&cluster.root_fp(), folders);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    (a, node_a, b, node_b)
}

/// A writes `path` in `folder` and both nodes sync until B holds it.
async fn share(a: &Device, node_a: &Node, b: &Device, node_b: &Node, folder: &str, path: &str) {
    let bytes = content(7);
    a.write(folder, path, &bytes);
    sync(node_a).await;
    sync_until(node_b, "the first copy", || {
        b.read(folder, path).as_deref() == Some(&bytes[..])
    })
    .await;
}

/// The only trash entry's data file in B's folder.
fn trash_data(b: &Device, folder: &str) -> PathBuf {
    let trash = b.folder(folder).join(".syncroh/trash");
    let mut entries: Vec<PathBuf> = std::fs::read_dir(trash)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    entries.pop().unwrap().join("data")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rename_arrives_without_its_content() {
    let (a, node_a, b, node_b) = two_nodes(61, &["f"]).await;
    share(&a, &node_a, &b, &node_b, "f", "big.bin").await;

    let before = received(&node_b);
    std::fs::rename(
        a.folder("f").join("big.bin"),
        a.folder("f").join("moved.bin"),
    )
    .unwrap();
    sync(&node_a).await;
    sync_until(&node_b, "the rename", || {
        b.read("f", "moved.bin").as_deref() == Some(&content(7)[..])
            && b.read("f", "big.bin").is_none()
    })
    .await;
    let rx = received(&node_b) - before;
    assert!(rx < SMALL_RX, "received {rx} bytes for a rename");

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_duplicate_in_another_folder_is_copied_locally() {
    let (a, node_a, b, node_b) = two_nodes(63, &["one", "two"]).await;
    share(&a, &node_a, &b, &node_b, "one", "a.bin").await;

    let before = received(&node_b);
    a.write("two", "copy.bin", &content(7));
    sync(&node_a).await;
    sync_until(&node_b, "the duplicate", || {
        b.read("two", "copy.bin").as_deref() == Some(&content(7)[..])
    })
    .await;
    let rx = received(&node_b) - before;
    assert!(rx < SMALL_RX, "received {rx} bytes for a duplicate");
    assert_eq!(b.read("one", "a.bin").as_deref(), Some(&content(7)[..]));

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

/// C may read `shared` but not `private`. C writes, in `shared`, content B holds only in
/// `private`: B fetches it rather than copy it, since the record's author could not read where
/// B has it (plan M5 decision 7), so B never serves C's readers what C could not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn content_from_a_folder_its_author_may_not_read_is_fetched() {
    let (a, b, c) = (
        Device::new("a", 71),
        Device::new("b", 72),
        Device::new("c", 73),
    );
    let cluster = Cluster::new(
        &[&a, &b, &c],
        &[("private", &[&a, &b]), ("shared", &[&a, &b, &c])],
    );
    a.write_config(&cluster.root_fp(), &["private", "shared"]);
    b.write_config(&cluster.root_fp(), &["private", "shared"]);
    c.write_config(&cluster.root_fp(), &["shared"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    share(&a, &node_a, &b, &node_b, "private", "a.bin").await;
    node_a.stop().await.unwrap();
    let node_c = c.start(&cluster).await.unwrap();
    introduce(&b, &node_b, &c, &node_c);

    let before = received(&node_b);
    c.write("shared", "copy.bin", &content(7));
    sync(&node_c).await;
    sync_until(&node_b, "the shared copy", || {
        b.read("shared", "copy.bin").as_deref() == Some(&content(7)[..])
    })
    .await;
    let rx = received(&node_b) - before;
    assert!(rx >= SIZE as u64, "received only {rx} bytes");

    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
}

/// A deletes the file, B moves it to the trash, then A adds the same content again.
async fn delete_then_add_again(a: &Device, node_a: &Node, b: &Device, node_b: &Node) -> PathBuf {
    share(a, node_a, b, node_b, "f", "a.bin").await;
    std::fs::remove_file(a.folder("f").join("a.bin")).unwrap();
    sync(node_a).await;
    sync_until(node_b, "the delete", || b.read("f", "a.bin").is_none()).await;
    let entries = node_b.list_trash("f").await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].content, Some(blake3_of(&content(7))));
    trash_data(b, "f")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trashed_content_is_reused() {
    let (a, node_a, b, node_b) = two_nodes(65, &["f"]).await;
    delete_then_add_again(&a, &node_a, &b, &node_b).await;

    let before = received(&node_b);
    a.write("f", "back.bin", &content(7));
    sync(&node_a).await;
    sync_until(&node_b, "the re-added file", || {
        b.read("f", "back.bin").as_deref() == Some(&content(7)[..])
    })
    .await;
    let rx = received(&node_b) - before;
    assert!(
        rx < SMALL_RX,
        "received {rx} bytes for content in the trash"
    );

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupted_local_copy_falls_back_to_the_network() {
    let (a, node_a, b, node_b) = two_nodes(67, &["f"]).await;
    let data = delete_then_add_again(&a, &node_a, &b, &node_b).await;
    // The trash entry still claims the content, but its bytes changed (same size).
    let mut corrupted = content(7);
    corrupted[SIZE / 2] ^= 0xff;
    std::fs::write(&data, &corrupted).unwrap();

    let before = received(&node_b);
    a.write("f", "back.bin", &content(7));
    sync(&node_a).await;
    sync_until(&node_b, "the re-added file", || {
        b.read("f", "back.bin").as_deref() == Some(&content(7)[..])
    })
    .await;
    let rx = received(&node_b) - before;
    assert!(rx >= SIZE as u64, "received only {rx} bytes");
    let path = NfcPath::parse("back.bin").unwrap();
    let entry = node_b.index_entry("f", &path).await.unwrap().unwrap();
    assert_eq!(entry.record.content, Some(blake3_of(&content(7))));
    assert_eq!(
        std::fs::read(&data).unwrap(),
        corrupted,
        "the trash is left alone"
    );

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

/// B ignores the new name while the rename arrives, so its old file goes to the trash and the
/// new one is only recorded; with A stopped, un-ignoring the name must fill it from the trash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rename_completes_with_no_peer_connected() {
    let (a, node_a, b, node_b) = two_nodes(69, &["f"]).await;
    let plain = std::fs::read_to_string(b.config_path()).unwrap();
    std::fs::write(
        b.config_path(),
        format!("{plain}ignore = [\"moved.bin\"]\n"),
    )
    .unwrap();
    node_b.reload().await.unwrap();
    share(&a, &node_a, &b, &node_b, "f", "big.bin").await;

    std::fs::rename(
        a.folder("f").join("big.bin"),
        a.folder("f").join("moved.bin"),
    )
    .unwrap();
    sync(&node_a).await;
    sync_until(&node_b, "the delete", || b.read("f", "big.bin").is_none()).await;
    assert_eq!(b.read("f", "moved.bin"), None);
    node_a.stop().await.unwrap();

    std::fs::write(b.config_path(), plain).unwrap();
    node_b.reload().await.unwrap();
    sync_until(&node_b, "the rename", || {
        b.read("f", "moved.bin").as_deref() == Some(&content(7)[..])
    })
    .await;

    node_b.stop().await.unwrap();
}
