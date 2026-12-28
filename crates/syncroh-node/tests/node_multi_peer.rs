// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multi-peer fetch (M4 decision 5) between running nodes: B fetches content that several
//! members hold, in 1 MiB pieces from all of them at once.
//!
//! What each holder served is read from its endpoint's UDP send counters (iroh's socket
//! metrics): hellos, batches and acknowledgements add a few kilobytes, the pieces it served
//! add the rest. B adds the folder only once it is connected to every holder, so each fetch
//! starts with all of them.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use node_support::*;
use tokio::sync::oneshot;

const FOLDER: &str = "f";
/// 16 pieces.
const SIZE: usize = 16 << 20;
const MIB: u64 = 1 << 20;
/// How long a [`SlowNode`] sleeps at a time. Shorter sleeps let it keep up with the other holders
/// on a busy machine; much longer ones make the test slow and flaky.
const STALL: Duration = Duration::from_millis(200);
/// The same for a source that has to send a whole copy, which at [`STALL`] takes longer than
/// [`WAIT`] on the macOS runners.
const SOURCE_STALL: Duration = Duration::from_millis(50);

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

/// UDP payload bytes the node's endpoint sent.
fn sent(node: &Node) -> u64 {
    let socket = &node.endpoint().metrics().socket;
    socket.send_ipv4.get() + socket.send_ipv6.get()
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

/// Waits until `node` has a session with `count` peers.
async fn wait_connected(node: &Node, count: usize) {
    let started = Instant::now();
    loop {
        if node.status().await.unwrap().peers.len() == count {
            return;
        }
        assert!(started.elapsed() < WAIT, "never connected to {count} peers");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// B and the holders, all members of [`FOLDER`]; the devices in `without` are members that do
/// not run it, so they answer that they do not hold its content.
struct Net {
    cluster: Cluster,
    b: Device,
    holders: Vec<Device>,
    without: Vec<Device>,
}

impl Net {
    fn new(seed: u8, holders: usize, without: usize) -> Net {
        const NAMES: [&str; 5] = ["a", "c", "d", "e", "g"];
        let b = Device::new("b", seed);
        let mut others: Vec<Device> = NAMES[..holders + without]
            .iter()
            .zip(1..)
            .map(|(name, offset)| Device::new(name, seed + offset))
            .collect();
        let without = others.split_off(holders);
        let all: Vec<&Device> = std::iter::once(&b).chain(&others).chain(&without).collect();
        let cluster = Cluster::new(&all, &[(FOLDER, &all)]);
        for holder in &others {
            holder.write_config(&cluster.root_fp(), &[FOLDER]);
        }
        for device in std::iter::once(&b).chain(&without) {
            device.write_config(&cluster.root_fp(), &[]);
        }
        Net {
            cluster,
            b,
            holders: others,
            without,
        }
    }

    /// Starts every device but B and lets them find each other.
    async fn start_others(&self) -> Vec<Node> {
        let devices: Vec<&Device> = self.holders.iter().chain(&self.without).collect();
        let mut nodes = Vec::new();
        for device in &devices {
            nodes.push(device.start(&self.cluster).await.unwrap());
        }
        for (i, (one, one_node)) in devices.iter().zip(&nodes).enumerate() {
            for (other, other_node) in devices.iter().zip(&nodes).skip(i + 1) {
                introduce(one, one_node, other, other_node);
            }
        }
        nodes
    }

    /// Starts B, waits until every holder connected to it, and only then adds [`FOLDER`]. The
    /// members without the folder dial nobody for it, so B reaches them only once it runs it.
    async fn start_b(&self, others: &[&Node]) -> Node {
        let node_b = self.b.start(&self.cluster).await.unwrap();
        let devices = self.holders.iter().chain(&self.without);
        for (device, node) in devices.zip(others) {
            introduce(&self.b, &node_b, device, node);
        }
        wait_connected(&node_b, self.holders.len()).await;
        node_b
            .add_folder(FolderConfig::new(FOLDER, self.b.folder(FOLDER)))
            .await
            .unwrap();
        node_b
    }
}

/// The first holder writes `files`; every holder syncs until it holds them.
async fn share(net: &Net, holders: &[&Node], files: &[(String, Vec<u8>)]) {
    for (path, bytes) in files {
        net.holders[0].write(FOLDER, path, bytes);
    }
    sync(holders[0]).await;
    for (device, node) in net.holders.iter().zip(holders).skip(1) {
        sync_until(node, "a holder's copy", || {
            files
                .iter()
                .all(|(path, bytes)| device.read(FOLDER, path).as_deref() == Some(&bytes[..]))
        })
        .await;
    }
}

async fn b_receives(net: &Net, node_b: &Node, files: &[(String, Vec<u8>)]) {
    sync_until(node_b, "B's copy", || {
        files
            .iter()
            .all(|(path, bytes)| net.b.read(FOLDER, path).as_deref() == Some(&bytes[..]))
    })
    .await;
    for (path, bytes) in files {
        let path = NfcPath::parse(path).unwrap();
        let entry = node_b.index_entry(FOLDER, &path).await.unwrap().unwrap();
        assert_eq!(entry.record.content, Some(blake3_of(bytes)));
    }
}

async fn stop_all(nodes: impl IntoIterator<Item = Node>) {
    for node in nodes {
        node.stop().await.unwrap();
    }
}

/// A node on a runtime of its own, whose only thread sleeps for `stall` most of the time while
/// `slow` is set: a device that serves far slower than the others.
struct SlowNode {
    node: Node,
    slow: Arc<AtomicBool>,
    done: oneshot::Sender<()>,
}

impl SlowNode {
    async fn start(device: &Device, cluster: &Cluster, stall: Duration) -> SlowNode {
        let store = Store::open(device.state_dir().join("index.redb")).unwrap();
        store.put_log_entries(&cluster.entries()).unwrap();
        drop(store);
        let options = device.options();
        let slow = Arc::new(AtomicBool::new(false));
        let (started, node) = oneshot::channel();
        let (done, finish) = oneshot::channel::<()>();
        let throttle = slow.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                // Deliberately blocks the runtime's only thread: everything else on it runs
                // in short gaps between the sleeps.
                tokio::spawn(async move {
                    loop {
                        if throttle.load(Ordering::Relaxed) {
                            std::thread::sleep(stall);
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                });
                let _ = started.send(Node::start(options).await.unwrap());
                let _ = finish.await;
            });
        });
        SlowNode {
            node: node.await.unwrap(),
            slow,
            done,
        }
    }

    fn set_slow(&self, slow: bool) {
        self.slow.store(slow, Ordering::Relaxed);
    }

    async fn stop(self) {
        self.set_slow(false);
        let _ = self.node.stop().await;
        let _ = self.done.send(());
    }
}

/// Three holders each serve a share of one file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_three_peer_fetch_takes_pieces_from_every_peer() {
    let net = Net::new(111, 3, 0);
    let others = net.start_others().await;
    let refs: Vec<&Node> = others.iter().collect();
    let files = vec![("big.bin".to_owned(), content(1, SIZE))];
    share(&net, &refs, &files).await;

    let before: Vec<u64> = refs.iter().map(|node| sent(node)).collect();
    let node_b = net.start_b(&refs).await;
    b_receives(&net, &node_b, &files).await;
    let served: Vec<u64> = refs
        .iter()
        .zip(&before)
        .map(|(node, before)| sent(node) - before)
        .collect();
    for (holder, served) in net.holders.iter().zip(&served) {
        assert!(
            *served >= SIZE as u64 / 8,
            "{} served only {served} bytes of {SIZE}: {served:?}",
            holder.name
        );
    }
    stop_all(others.into_iter().chain([node_b])).await;
}

/// A holder that leaves while serving: its pieces go to the other two, and the file B ends up
/// with has the content's root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_leaving_mid_fetch_loses_its_pieces_to_the_others() {
    let net = Net::new(121, 3, 0);
    let mut others = net.start_others().await;
    let refs: Vec<&Node> = others.iter().collect();
    let files = vec![("big.bin".to_owned(), content(2, 2 * SIZE))];
    share(&net, &refs, &files).await;

    let leaving = &others[1];
    let before = sent(leaving);
    let node_b = net.start_b(&others.iter().collect::<Vec<_>>()).await;
    let started = Instant::now();
    while sent(leaving) - before < 2 * MIB {
        assert!(started.elapsed() < WAIT, "the leaving peer never served");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    leaving.endpoint().close().await;
    assert_ne!(
        net.b.read(FOLDER, "big.bin").as_deref(),
        Some(&files[0].1[..]),
        "the fetch finished before the peer left; the test needs a larger file"
    );
    let _ = others.remove(1).stop().await;
    b_receives(&net, &node_b, &files).await;
    stop_all(others.into_iter().chain([node_b])).await;
}

/// A member that does not hold the content answers so and drops out; the holders serve all of
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_without_the_content_drops_out() {
    let net = Net::new(131, 2, 1);
    let others = net.start_others().await;
    let refs: Vec<&Node> = others.iter().collect();
    let files = vec![("big.bin".to_owned(), content(3, SIZE))];
    share(&net, &refs[..2], &files).await;

    let before: Vec<u64> = refs.iter().map(|node| sent(node)).collect();
    let node_b = net.start_b(&refs).await;
    b_receives(&net, &node_b, &files).await;
    let served: Vec<u64> = refs
        .iter()
        .zip(&before)
        .map(|(node, before)| sent(node) - before)
        .collect();
    assert!(served[0] + served[1] >= SIZE as u64, "{served:?}");
    assert!(served[2] < MIB, "the member without it sent {served:?}");
    stop_all(others.into_iter().chain([node_b])).await;
}

/// Once the fast holders have served every other piece, they also fetch the pieces a very slow
/// holder still owes (the endgame); the copies that arrive later are dropped, and the file has
/// the content's root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endgame_copies_of_a_slow_peers_pieces_keep_the_file_whole() {
    let net = Net::new(141, 3, 0);
    let a = net.holders[0].start(&net.cluster).await.unwrap();
    let c = net.holders[1].start(&net.cluster).await.unwrap();
    let slow = SlowNode::start(&net.holders[2], &net.cluster, STALL).await;
    introduce(&net.holders[0], &a, &net.holders[1], &c);
    introduce(&net.holders[0], &a, &net.holders[2], &slow.node);
    introduce(&net.holders[1], &c, &net.holders[2], &slow.node);
    let files = vec![("big.bin".to_owned(), content(4, SIZE))];
    share(&net, &[&a, &c, &slow.node], &files).await;

    slow.set_slow(true);
    let before = sent(&slow.node);
    let node_b = net.start_b(&[&a, &c, &slow.node]).await;
    let started = Instant::now();
    b_receives(&net, &node_b, &files).await;
    let elapsed = started.elapsed();
    let served = sent(&slow.node) - before;
    // Without the endgame B would wait for every piece the slow holder took.
    assert!(
        served < 4 * MIB,
        "the slow holder served {served} bytes in {elapsed:?}: its pieces were not taken over"
    );
    stop_all([a, c, node_b]).await;
    slow.stop().await;
}

/// Each fetch of a file that fits one piece goes to one peer, and new fetches take turns among
/// the peers instead of all going to the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_single_piece_fetches_spread_across_peers() {
    let net = Net::new(151, 3, 0);
    let others = net.start_others().await;
    let refs: Vec<&Node> = others.iter().collect();
    let files: Vec<(String, Vec<u8>)> = (0..12)
        .map(|i| (format!("small-{i}.bin"), content(100 + i, 512 << 10)))
        .collect();
    share(&net, &refs, &files).await;

    let before: Vec<u64> = refs.iter().map(|node| sent(node)).collect();
    let node_b = net.start_b(&refs).await;
    b_receives(&net, &node_b, &files).await;
    let served: Vec<u64> = refs
        .iter()
        .zip(&before)
        .map(|(node, before)| sent(node) - before)
        .collect();
    for (holder, served) in net.holders.iter().zip(&served) {
        assert!(
            *served >= MIB,
            "{} served only {served} bytes of 6 MiB: {served:?}",
            holder.name
        );
    }
    stop_all(others.into_iter().chain([node_b])).await;
}

type Files = Vec<(String, Vec<u8>)>;

/// Two devices fetch `files` from one slow source at the same time, and end up with them; all
/// three held `earlier` before. Returns how many times over the source sent the files.
async fn copies_a_slow_source_sends(seed: u8, earlier: &Files, files: &Files) -> f64 {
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
            sync_until(node_b, "B's copy", || holds(b, files)),
            sync_until(node_c, "C's copy", || holds(c, files)),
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
    let copies = copies_a_slow_source_sends(171, &vec![], &files).await;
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
    let copies = copies_a_slow_source_sends(181, &earlier, &files).await;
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
    let copies = copies_a_slow_source_sends(191, &file(older), &file(newer)).await;
    assert!(copies < 0.2, "the source sent {copies:.2} copies");
}

/// When every member answers that it does not hold the content, the planner gets
/// `ApplyFailed` and the fetch stops waiting, as with one peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_peer_lacking_the_content_fails_the_fetch() {
    let net = Net::new(161, 1, 2);
    let a = &net.holders[0];
    let published = content(5, 3 << 20);
    a.write(FOLDER, "lost.bin", &published);
    // A never notices the change below: no watcher event and no hourly scan in time.
    let quiet = WatchSettings {
        debounce: Duration::from_secs(3600),
        full_rescan_every: Duration::from_secs(3600),
    };
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&net.cluster.entries()).unwrap();
    drop(store);
    let node_a = a.launch_watching(quiet).await.unwrap();
    sync(&node_a).await;
    // The published content is gone from A's disk, and so is its outboard.
    a.write(FOLDER, "lost.bin", b"something else");
    let outboard = a
        .folder(FOLDER)
        .join(".syncroh/outboard")
        .join(hex(&blake3_of(&published)));
    std::fs::remove_file(outboard).unwrap();

    let mut others = vec![node_a];
    for device in &net.without {
        others.push(device.start(&net.cluster).await.unwrap());
    }
    let devices: Vec<&Device> = net.holders.iter().chain(&net.without).collect();
    for (i, (one, one_node)) in devices.iter().zip(&others).enumerate() {
        for (other, other_node) in devices.iter().zip(&others).skip(i + 1) {
            introduce(one, one_node, other, other_node);
        }
    }
    let node_b = net.start_b(&others.iter().collect::<Vec<_>>()).await;
    sync(&node_b).await;
    let started = Instant::now();
    loop {
        let status = node_b.status().await.unwrap();
        let folder = &status.folders[0];
        if folder.pending_fetches == 0 {
            break;
        }
        assert!(
            started.elapsed() < WAIT,
            "the fetch kept waiting: {folder:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(net.b.read(FOLDER, "lost.bin").is_none());
    stop_all(others.into_iter().chain([node_b])).await;
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
