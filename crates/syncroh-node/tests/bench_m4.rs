// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! M4 speed benchmarks (decision 6): loopback nodes, one scenario per test, each printing
//! `bench <name> secs=<f> rx_bytes=<n> written_bytes=<n> root_ok=<bool>`.
//!
//! - `secs`: from the change on the sender until the receiver's files match.
//! - `rx_bytes`: UDP payload bytes the receiver's endpoint took in (iroh socket metrics), so
//!   QUIC and protocol overhead are included, not only block bytes.
//! - `written_bytes`: bytes the whole test process wrote through write syscalls
//!   (`/proc/self/io` `wchar`) during the window; it includes the store and the sender's index.
//! - `root_ok`: the BLAKE3 roots of the sender's and receiver's files agree.
//!
//! Run: `cargo test --release -p syncroh-node --test bench_m4 -- --ignored --nocapture
//! --test-threads=1`. `SYNCROH_BENCH_MIB` (default 1024) scales the big file and the number of
//! small files, so a small value smoke-runs every scenario.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use node_support::*;

const MIB: u64 = 1 << 20;
const GROUP: u64 = 64 * 1024;
const SMALL_FILE: usize = 100 * 1024;
const SMALL_FILES_AT_1GIB: u64 = 10_000;
const LIMIT: Duration = Duration::from_secs(3600);
const FOLDER: &str = "bench";

fn big_size() -> u64 {
    let mib = std::env::var("SYNCROH_BENCH_MIB")
        .ok()
        .map(|text| text.parse::<u64>().expect("SYNCROH_BENCH_MIB is a number"))
        .unwrap_or(1024);
    mib.max(1) * MIB
}

/// xorshift64*: deterministic bytes so runs compare.
struct Bytes(u64);

impl Bytes {
    fn new(seed: u64) -> Bytes {
        Bytes(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn fill(&mut self, buffer: &mut [u8]) {
        for chunk in buffer.chunks_mut(8) {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let word = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

fn write_random(path: &Path, size: u64, seed: u64) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut out = BufWriter::new(File::create(path).unwrap());
    let mut bytes = Bytes::new(seed);
    let mut buffer = vec![0; MIB as usize];
    let mut left = size;
    while left > 0 {
        let take = left.min(MIB) as usize;
        bytes.fill(&mut buffer[..take]);
        out.write_all(&buffer[..take]).unwrap();
        left -= take as u64;
    }
    out.into_inner().unwrap().sync_all().unwrap();
}

fn root_of(path: &Path) -> Option<[u8; 32]> {
    let file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file).ok()?;
    Some(*hasher.finalize().as_bytes())
}

fn written_so_far() -> u64 {
    let io = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    io.lines()
        .find_map(|line| line.strip_prefix("wchar: "))
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

fn received(node: &Node) -> u64 {
    let socket = &node.endpoint().metrics().socket;
    socket.recv_data_ipv4.get() + socket.recv_data_ipv6.get()
}

/// The window from the sender's change to the receiver holding matching files.
struct Window {
    name: &'static str,
    started: Instant,
    rx_start: u64,
    written_start: u64,
}

impl Window {
    fn start(name: &'static str, receiver: Option<&Node>) -> Window {
        Window {
            name,
            started: Instant::now(),
            rx_start: receiver.map_or(0, received),
            written_start: written_so_far(),
        }
    }

    /// Syncs `sender` once, then the receiver until every `(sender path, receiver path)` pair
    /// has equal roots, and prints the line. The clock stops when a sync returns, so hashing
    /// the files to compare is not counted; the sender's roots are hashed before it starts.
    async fn finish(self, sender: &Node, receiver: &Node, pairs: &[(&Path, &Path)]) {
        let roots: Vec<_> = pairs
            .iter()
            .map(|(from, _)| root_of(from).unwrap())
            .collect();
        let hashing = self.started.elapsed();
        sync_long(sender).await;
        loop {
            sync_long(receiver).await;
            let secs = (self.started.elapsed() - hashing).as_secs_f64();
            let rx = received(receiver) - self.rx_start;
            let written = written_so_far() - self.written_start;
            let matching = pairs
                .iter()
                .zip(&roots)
                .all(|((_, to), root)| root_of(to).as_ref() == Some(root));
            if matching && self.name == "setup" {
                return;
            }
            if matching {
                println!(
                    "bench {} secs={secs:.3} rx_bytes={rx} written_bytes={written} root_ok=true",
                    self.name
                );
                return;
            }
            assert!(
                self.started.elapsed() < LIMIT,
                "{} never matched",
                self.name
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

async fn sync_long(node: &Node) {
    tokio::time::timeout(LIMIT, node.sync_once())
        .await
        .expect("sync_once returned in time")
        .unwrap();
}

/// Two nodes sharing `folders`, sender first.
async fn two_nodes(folders: &[&str]) -> (Device, Node, Device, Node) {
    let (a, b) = (Device::new("a", 41), Device::new("b", 42));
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

/// Both nodes hold `big.bin` (the random file of seed 1) before the timed change.
async fn two_nodes_holding_big() -> (Device, Node, Device, Node) {
    let (a, node_a, b, node_b) = two_nodes(&[FOLDER]).await;
    write_random(&a.folder(FOLDER).join("big.bin"), big_size(), 1);
    let window = Window::start("setup", Some(&node_b));
    let (from, to) = (
        a.folder(FOLDER).join("big.bin"),
        b.folder(FOLDER).join("big.bin"),
    );
    window.finish(&node_a, &node_b, &[(&from, &to)]).await;
    (a, node_a, b, node_b)
}

async fn stop(nodes: Vec<Node>) {
    for node in nodes {
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn fresh_1gib() {
    let (a, node_a, b, node_b) = two_nodes(&[FOLDER]).await;
    let (from, to) = (
        a.folder(FOLDER).join("big.bin"),
        b.folder(FOLDER).join("big.bin"),
    );
    write_random(&from, big_size(), 1);
    let window = Window::start("fresh_1gib", Some(&node_b));
    window.finish(&node_a, &node_b, &[(&from, &to)]).await;
    stop(vec![node_a, node_b]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn rename_1gib() {
    let (a, node_a, b, node_b) = two_nodes_holding_big().await;
    let (from, to) = (
        a.folder(FOLDER).join("moved.bin"),
        b.folder(FOLDER).join("moved.bin"),
    );
    std::fs::rename(a.folder(FOLDER).join("big.bin"), &from).unwrap();
    let window = Window::start("rename_1gib", Some(&node_b));
    window.finish(&node_a, &node_b, &[(&from, &to)]).await;
    assert!(!b.folder(FOLDER).join("big.bin").exists());
    stop(vec![node_a, node_b]).await;
}

/// Rewrites `percent`% of the 64 KiB groups in place, spread evenly across the file.
async fn edit(name: &'static str, percent: u64) {
    let (a, node_a, b, node_b) = two_nodes_holding_big().await;
    let (from, to) = (
        a.folder(FOLDER).join("big.bin"),
        b.folder(FOLDER).join("big.bin"),
    );
    let groups = big_size().div_ceil(GROUP);
    let changed = (groups * percent).div_ceil(100).max(1);
    let file = std::fs::OpenOptions::new().write(true).open(&from).unwrap();
    let mut bytes = Bytes::new(1000 + percent);
    let mut buffer = vec![0; GROUP as usize];
    for index in 0..changed {
        let group = index * groups / changed;
        let offset = group * GROUP;
        let length = GROUP.min(big_size() - offset) as usize;
        bytes.fill(&mut buffer[..length]);
        file.write_all_at(&buffer[..length], offset).unwrap();
    }
    file.sync_all().unwrap();
    drop(file);
    let window = Window::start(name, Some(&node_b));
    window.finish(&node_a, &node_b, &[(&from, &to)]).await;
    stop(vec![node_a, node_b]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn edit_1gib_1_percent() {
    edit("edit_1gib_1_percent", 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn edit_1gib_10_percent() {
    edit("edit_1gib_10_percent", 10).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn edit_1gib_50_percent() {
    edit("edit_1gib_50_percent", 50).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn insert_1_byte_at_start_1gib() {
    let (a, node_a, b, node_b) = two_nodes_holding_big().await;
    let (from, to) = (
        a.folder(FOLDER).join("big.bin"),
        b.folder(FOLDER).join("big.bin"),
    );
    // Built outside the folder, then renamed over the file, so no scan sees it half written.
    let staged = a.dir.path().join("inserted.bin");
    {
        let mut out = BufWriter::new(File::create(&staged).unwrap());
        out.write_all(&[0x5a]).unwrap();
        std::io::copy(&mut File::open(&from).unwrap(), &mut out).unwrap();
        out.into_inner().unwrap().sync_all().unwrap();
    }
    std::fs::rename(&staged, &from).unwrap();
    let window = Window::start("insert_1_byte_at_start_1gib", Some(&node_b));
    window.finish(&node_a, &node_b, &[(&from, &to)]).await;
    stop(vec![node_a, node_b]).await;
}

/// A and C both hold the file; B starts empty and fetches it. The window covers B's start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn three_peers_1gib() {
    let (a, b, c) = (
        Device::new("a", 51),
        Device::new("b", 52),
        Device::new("c", 53),
    );
    let cluster = Cluster::new(&[&a, &b, &c], &[(FOLDER, &[&a, &b, &c])]);
    for device in [&a, &b, &c] {
        device.write_config(&cluster.root_fp(), &[FOLDER]);
    }
    let node_a = a.start(&cluster).await.unwrap();
    let node_c = c.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &c, &node_c);
    let from = a.folder(FOLDER).join("big.bin");
    write_random(&from, big_size(), 1);
    let setup = Window::start("setup", Some(&node_c));
    let on_c = c.folder(FOLDER).join("big.bin");
    setup.finish(&node_a, &node_c, &[(&from, &on_c)]).await;

    let window = Window::start("three_peers_1gib", None);
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    introduce(&c, &node_c, &b, &node_b);
    let to = b.folder(FOLDER).join("big.bin");
    window.finish(&node_a, &node_b, &[(&from, &to)]).await;
    stop(vec![node_a, node_b, node_c]).await;
}

/// The receiver holds the small files in folder `one`; the sender adds the same content to
/// folder `two`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release --ignored"]
async fn duplicates_10k_small() {
    let (a, node_a, b, node_b) = two_nodes(&["one", "two"]).await;
    let count = (SMALL_FILES_AT_1GIB * big_size() / (1024 * MIB)).max(1);
    let name = |index: u64| format!("d{:02}/f{index:05}.bin", index % 100);
    for index in 0..count {
        write_random(
            &a.folder("one").join(name(index)),
            SMALL_FILE as u64,
            10_000 + index,
        );
    }
    let setup = Window::start("setup", Some(&node_b));
    let (from_one, to_one) = (a.folder("one").join(name(0)), b.folder("one").join(name(0)));
    let last = name(count - 1);
    let (from_last, to_last) = (a.folder("one").join(&last), b.folder("one").join(&last));
    setup
        .finish(
            &node_a,
            &node_b,
            &[(&from_one, &to_one), (&from_last, &to_last)],
        )
        .await;
    for index in 0..count {
        let path = a.folder("two").join(name(index));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::copy(a.folder("one").join(name(index)), path).unwrap();
    }

    let window = Window::start("duplicates_10k_small", Some(&node_b));
    let sources: Vec<_> = (0..count).map(|i| a.folder("two").join(name(i))).collect();
    let targets: Vec<_> = (0..count).map(|i| b.folder("two").join(name(i))).collect();
    let pairs: Vec<(&Path, &Path)> = sources
        .iter()
        .zip(&targets)
        .map(|(from, to)| (from.as_path(), to.as_path()))
        .collect();
    window.finish(&node_a, &node_b, &pairs).await;
    stop(vec![node_a, node_b]).await;
}
