// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A Cedar `forbid` on `Read` for some paths keeps their content from the barred device (plan
//! M5): it never stores them, peers refuse it by path and by hash, and nobody launders the
//! content to it through a path it may read, over the network or by a local copy.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;
mod protocol_support;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::endpoint::Connection;
use node_support::*;
use protocol_support::{BlocksRefusal, Message, endpoint_speaking};
use syncroh_node::protocol::Version;
use syncroh_node::syncroh_core::index::{
    DeviceShort, FileRecord, Kind, LocalState, SignedBatch, VersionVector,
};
use syncroh_node::syncroh_core::spec::PolicyFile;

const FOLDER: &str = "docs";

/// A may not read `private/`.
const BAR_A_FROM_PRIVATE: &str = r#"forbid (principal, action == Action::"Read", resource)
    when { principal.name == "a" && context.path like "private/*" };"#;

fn bytes(seed: u8) -> Vec<u8> {
    (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ seed)
        .collect()
}

/// Every device in one folder, with `policy` as a user `.cedar` file.
fn cluster(devices: &[&Device], policy: Option<&str>) -> Cluster {
    let members: Vec<Member> = devices.iter().map(|device| device.member()).collect();
    let names: Vec<&str> = devices.iter().map(|device| device.name).collect();
    let folders: &[(&str, &[&str])] = &[(FOLDER, &names)];
    let mut cluster = Cluster::with_admins(1, &members, folders, &[]);
    if let Some(source) = policy {
        let mut next = spec(cluster.log.head(), &members, folders, &[]);
        next.policies.push(PolicyFile {
            name: "private.cedar".to_owned(),
            source: source.to_owned(),
        });
        cluster.log.apply(next, &cluster.root).unwrap();
    }
    cluster
}

async fn start(device: &Device, cluster: &Cluster) -> Node {
    device.write_config(&cluster.root_fp(), &[FOLDER]);
    device.start(cluster).await.unwrap()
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

/// Lets `node` work for a few seconds, for a negative check.
async fn settle(node: &Node) {
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        let _ = tokio::time::timeout(Duration::from_secs(5), node.sync_once()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn local_state(node: &Node, path: &str) -> Option<LocalState> {
    let entry = node
        .index_entry(FOLDER, &NfcPath::parse(path).unwrap())
        .await
        .unwrap();
    entry.map(|entry| entry.local)
}

async fn pending_fetches(node: &Node) -> usize {
    let status = node.status().await.unwrap();
    status
        .folders
        .iter()
        .find(|folder| folder.id == FOLDER)
        .map_or(0, |folder| folder.pending_fetches)
}

/// Waits until `node` fetches the content of `public/x.bin`, or already holds it.
async fn heard_of_x(device: &Device, node: &Node) {
    let started = Instant::now();
    while pending_fetches(node).await == 0 && device.read(FOLDER, "public/x.bin").is_none() {
        assert!(
            started.elapsed() < WAIT,
            "{} never heard of public/x.bin",
            device.name
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn raw_device(device: &Device) -> protocol_support::Device {
    let keys = device.keys();
    protocol_support::Device {
        name: device.name,
        key_seed: 0,
        key: keys.signing_key().unwrap(),
        secret: keys.endpoint_secret().unwrap(),
    }
}

/// The node tests' cluster as the protocol helpers take it (root seed 1).
fn raw_cluster(cluster: &Cluster) -> protocol_support::Cluster {
    protocol_support::Cluster {
        root: SigningKey::from_seed(&Seed::from_bytes(&[1; 32]), "root").unwrap(),
        log: cluster.log.clone(),
    }
}

/// `me`, run by hand over `syncroh/4`, connects to `to`'s node and pushes `batches`.
struct RawPeer {
    endpoint: iroh::Endpoint,
    conn: Connection,
}

impl RawPeer {
    /// Leaves, so the node stops asking this peer, which serves nothing, for content.
    async fn close(self) {
        self.conn.close(0u32.into(), b"done");
        self.endpoint.close().await;
    }
}

async fn dial_as(
    me: &Device,
    to: &Device,
    node: &Node,
    cluster: &Cluster,
    batches: Vec<SignedBatch>,
) -> RawPeer {
    let raw = raw_device(me);
    let endpoint = endpoint_speaking(&raw.secret, Version::V4).await;
    let pushed = batches.into_iter().map(Message::pushed_batch).collect();
    let conn = protocol_support::dial_raw_sending(
        &endpoint,
        &raw,
        &raw_device(to),
        node.endpoint().addr(),
        &raw_cluster(cluster),
        Version::V4,
        pushed,
    )
    .await;
    RawPeer { endpoint, conn }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A record by `author` at `path` naming `content`, which the author never held: what a
/// device that only knows a hash can sign.
fn forged(author: &Device, cluster: &Cluster, path: &str, content: &[u8]) -> SignedBatch {
    let key = author.keys().signing_key().unwrap();
    let device = DeviceShort::of(&key.public().fingerprint());
    let mut version = VersionVector::new();
    version.bump(device, now_s()).unwrap();
    let record = FileRecord {
        path: NfcPath::parse(path).unwrap(),
        kind: Kind::File,
        deleted: false,
        size: content.len() as u64,
        mtime_ns: now_s() as i64 * 1_000_000_000,
        exec: false,
        symlink_target: None,
        content: Some(blake3_of(content)),
        content_version: version.clone(),
        mode_version: version.clone(),
        version,
        modified_by: device,
        sequence: 1,
    };
    SignedBatch::sign(
        &key,
        &cluster.root_fp(),
        FOLDER.to_owned(),
        1,
        1,
        vec![record],
    )
    .unwrap()
}

fn path_blocks(path: &str, content: &[u8]) -> Message {
    Message::GetPathBlocks {
        folder: FOLDER.to_owned(),
        path: NfcPath::parse(path).unwrap(),
        content: blake3_of(content),
        ranges: vec![(0, 16)],
    }
}

fn hash_blocks(content: &[u8]) -> Message {
    Message::GetBlocks {
        folder: FOLDER.to_owned(),
        content: blake3_of(content),
        ranges: vec![(0, 16)],
    }
}

fn path_outboard(path: &str, content: &[u8]) -> Message {
    Message::GetPathOutboard {
        folder: FOLDER.to_owned(),
        path: NfcPath::parse(path).unwrap(),
        content: blake3_of(content),
    }
}

fn refused_blocks(answer: &[Message]) -> Option<BlocksRefusal> {
    match answer {
        [Message::BlocksRefused(refusal)] => Some(*refusal),
        _ => None,
    }
}

/// B and C, which may read everything, hold `private/y.bin` and `public/p.bin`.
async fn b_and_c_hold_private(b: &Device, c: &Device, cluster: &Cluster) -> (Node, Node) {
    let node_b = start(b, cluster).await;
    let node_c = start(c, cluster).await;
    introduce(b, &node_b, c, &node_c);
    b.write(FOLDER, "private/y.bin", &bytes(1));
    b.write(FOLDER, "public/p.bin", &bytes(2));
    sync(&node_b).await;
    sync_until(&node_c, "C holds B's files", || {
        c.read(FOLDER, "private/y.bin") == Some(bytes(1))
            && c.read(FOLDER, "public/p.bin") == Some(bytes(2))
    })
    .await;
    (node_b, node_c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_barred_device_never_holds_private_files() {
    let (a, b, c) = (
        Device::new("a", 1),
        Device::new("b", 2),
        Device::new("c", 3),
    );
    let cluster = cluster(&[&a, &b, &c], Some(BAR_A_FROM_PRIVATE));
    let (node_b, node_c) = b_and_c_hold_private(&b, &c, &cluster).await;
    let node_a = start(&a, &cluster).await;
    introduce(&a, &node_a, &b, &node_b);
    introduce(&a, &node_a, &c, &node_c);

    sync_until(&node_a, "A holds the public file", || {
        a.read(FOLDER, "public/p.bin") == Some(bytes(2))
    })
    .await;
    settle(&node_a).await;
    assert_eq!(a.read(FOLDER, "private/y.bin"), None);
    assert_eq!(
        local_state(&node_a, "private/y.bin").await,
        Some(LocalState::Ignored)
    );

    for node in [node_a, node_b, node_c] {
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_refuse_a_barred_device_by_path_and_by_hash() {
    let (a, b, c) = (
        Device::new("a", 11),
        Device::new("b", 12),
        Device::new("c", 13),
    );
    let cluster = cluster(&[&a, &b, &c], Some(BAR_A_FROM_PRIVATE));
    let (node_b, node_c) = b_and_c_hold_private(&b, &c, &cluster).await;
    let raw_a = dial_as(&a, &b, &node_b, &cluster, Vec::new()).await;

    let private = bytes(1);
    let answer = protocol_support::ask(&raw_a.conn, &path_blocks("private/y.bin", &private)).await;
    assert_eq!(
        refused_blocks(&answer),
        Some(BlocksRefusal::Denied),
        "{answer:?}"
    );
    let answer = protocol_support::ask(&raw_a.conn, &hash_blocks(&private)).await;
    assert_eq!(
        refused_blocks(&answer),
        Some(BlocksRefusal::Denied),
        "{answer:?}"
    );
    let answer =
        protocol_support::ask(&raw_a.conn, &path_outboard("private/y.bin", &private)).await;
    assert_eq!(
        answer,
        [Message::OutboardRefused {
            reason: BlocksRefusal::Denied
        }]
    );
    let answer = protocol_support::ask(&raw_a.conn, &path_blocks("public/p.bin", &bytes(2))).await;
    assert!(
        matches!(
            answer.as_slice(),
            [Message::Blocks { .. }, Message::BlocksEnd]
        ),
        "{answer:?}"
    );

    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
}

/// A signs a record at `public/x.bin` naming `private/y.bin`'s content. B refuses to serve it
/// for that path (its author may not read `private/`), C does not copy it from its own
/// `private/y.bin`, and A gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_public_record_does_not_launder_private_content() {
    let (a, b, c) = (
        Device::new("a", 21),
        Device::new("b", 22),
        Device::new("c", 23),
    );
    let cluster = cluster(&[&a, &b, &c], Some(BAR_A_FROM_PRIVATE));
    let (node_b, node_c) = b_and_c_hold_private(&b, &c, &cluster).await;
    let private = bytes(1);
    let batch = forged(&a, &cluster, "public/x.bin", &private);
    let raw_a = dial_as(&a, &b, &node_b, &cluster, vec![batch]).await;

    heard_of_x(&c, &node_c).await;
    raw_a.close().await;
    settle(&node_c).await;
    settle(&node_b).await;
    assert_eq!(c.read(FOLDER, "public/x.bin"), None);
    assert_eq!(b.read(FOLDER, "public/x.bin"), None);
    assert_eq!(local_state(&node_c, "public/x.bin").await, None);

    let raw_a = dial_as(&a, &b, &node_b, &cluster, Vec::new()).await;
    let answer = protocol_support::ask(&raw_a.conn, &path_blocks("public/x.bin", &private)).await;
    assert!(
        matches!(
            refused_blocks(&answer),
            Some(BlocksRefusal::NotFound | BlocksRefusal::Denied)
        ),
        "{answer:?}"
    );
    let answer = protocol_support::ask(&raw_a.conn, &hash_blocks(&private)).await;
    assert_eq!(
        refused_blocks(&answer),
        Some(BlocksRefusal::Denied),
        "{answer:?}"
    );

    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
}

/// With only C running, the forged record reaches C directly: C holds the content at
/// `private/y.bin` but does not copy it to `public/x.bin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_record_is_not_filled_by_a_local_copy() {
    let (a, b, c) = (
        Device::new("a", 31),
        Device::new("b", 32),
        Device::new("c", 33),
    );
    let cluster = cluster(&[&a, &b, &c], Some(BAR_A_FROM_PRIVATE));
    let (node_b, node_c) = b_and_c_hold_private(&b, &c, &cluster).await;
    node_b.stop().await.unwrap();
    let private = bytes(1);
    let batch = forged(&a, &cluster, "public/x.bin", &private);
    let raw_a = dial_as(&a, &c, &node_c, &cluster, vec![batch]).await;

    heard_of_x(&c, &node_c).await;
    raw_a.close().await;
    settle(&node_c).await;
    assert_eq!(c.read(FOLDER, "public/x.bin"), None);
    assert_eq!(c.read(FOLDER, "private/y.bin"), Some(private));

    node_c.stop().await.unwrap();
}

/// B, who may read `private/y.bin`, copies it to `public/z.bin`: a normal write, which A
/// receives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_by_a_reader_reaches_the_barred_device() {
    let (a, b, c) = (
        Device::new("a", 41),
        Device::new("b", 42),
        Device::new("c", 43),
    );
    let cluster = cluster(&[&a, &b, &c], Some(BAR_A_FROM_PRIVATE));
    let (node_b, node_c) = b_and_c_hold_private(&b, &c, &cluster).await;
    let node_a = start(&a, &cluster).await;
    introduce(&a, &node_a, &b, &node_b);
    introduce(&a, &node_a, &c, &node_c);

    b.write(FOLDER, "public/z.bin", &bytes(1));
    sync(&node_b).await;
    sync_until(&node_a, "A holds B's copy", || {
        a.read(FOLDER, "public/z.bin") == Some(bytes(1))
    })
    .await;
    assert_eq!(a.read(FOLDER, "private/y.bin"), None);

    for node in [node_a, node_b, node_c] {
        node.stop().await.unwrap();
    }
}

/// C fetches `private/y2.bin` while a forged record by A at `public/x.bin` names the same
/// content and joins that fetch: C writes only `private/y2.bin`, and A gets nothing from C.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_path_joining_a_fetch_is_not_written() {
    let (a, b, c) = (
        Device::new("a", 51),
        Device::new("b", 52),
        Device::new("c", 53),
    );
    let cluster = cluster(&[&a, &b, &c], Some(BAR_A_FROM_PRIVATE));
    let private = bytes(5);
    let node_b = start(&b, &cluster).await;
    b.write(FOLDER, "private/y2.bin", &private);
    sync(&node_b).await;
    node_b.stop().await.unwrap();
    let b_batches = {
        let store = Store::open(b.state_dir().join("index.redb")).unwrap();
        let author = b.fp();
        let mut batches = Vec::new();
        for (_, epoch) in store
            .batch_epochs(FOLDER)
            .unwrap()
            .into_iter()
            .filter(|(fp, _)| *fp == author)
        {
            batches.extend(store.batches_from(FOLDER, &author, epoch, 0, 1000).unwrap());
        }
        batches
    };
    assert!(!b_batches.is_empty());

    // Nobody C can reach holds the content yet: `private/y2.bin` starts its fetch, then the
    // forged record joins it.
    let node_c = start(&c, &cluster).await;
    let raw_a = dial_as(&a, &c, &node_c, &cluster, b_batches).await;
    let started = Instant::now();
    while pending_fetches(&node_c).await == 0 {
        assert!(
            started.elapsed() < WAIT,
            "C never started fetching private/y2.bin"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    raw_a.close().await;
    let forged = forged(&a, &cluster, "public/x.bin", &private);
    let raw_a = dial_as(&a, &c, &node_c, &cluster, vec![forged]).await;
    settle(&node_c).await;
    raw_a.close().await;

    let node_b = b.launch().await.unwrap();
    introduce(&b, &node_b, &c, &node_c);
    sync_until(&node_c, "C holds private/y2.bin", || {
        c.read(FOLDER, "private/y2.bin") == Some(private.clone())
    })
    .await;
    settle(&node_c).await;
    assert_eq!(c.read(FOLDER, "public/x.bin"), None);

    let raw_a = dial_as(&a, &c, &node_c, &cluster, Vec::new()).await;
    let answer = protocol_support::ask(&raw_a.conn, &path_blocks("public/x.bin", &private)).await;
    assert!(
        matches!(
            refused_blocks(&answer),
            Some(BlocksRefusal::NotFound | BlocksRefusal::Denied)
        ),
        "{answer:?}"
    );
    let answer = protocol_support::ask(&raw_a.conn, &hash_blocks(&private)).await;
    assert_eq!(
        refused_blocks(&answer),
        Some(BlocksRefusal::Denied),
        "{answer:?}"
    );

    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
}

/// Without a path `Read` rule, hash-only requests are served: a node limited to `syncroh/3`
/// still fetches from a current one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_syncroh_3_node_fetches_without_path_rules() {
    let (a, b) = (Device::new("a", 61), Device::new("b", 62));
    let cluster = cluster(&[&a, &b], None);
    let node_b = start(&b, &cluster).await;
    a.write_config(&cluster.root_fp(), &[FOLDER]);
    {
        let store = Store::open(a.state_dir().join("index.redb")).unwrap();
        store.put_log_entries(&cluster.entries()).unwrap();
    }
    let node_a = a
        .launch_with(|options| options.newest_protocol = Version::V3)
        .await
        .unwrap();
    introduce(&a, &node_a, &b, &node_b);

    b.write(FOLDER, "private/y.bin", &bytes(1));
    sync(&node_b).await;
    sync_until(&node_a, "the syncroh/3 node holds B's file", || {
        a.read(FOLDER, "private/y.bin") == Some(bytes(1))
    })
    .await;

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}
