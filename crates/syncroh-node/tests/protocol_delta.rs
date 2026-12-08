// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-place delta (M4 decision 4) at the transport level: reused groups are checked as they
//! are written, so an older file that changes during the fetch, or a peer's outboard that does
//! not verify, still ends in exactly the content asked for.

// The writer changing the older file uses positioned writes, which `std` has only on unix.
#![cfg(unix)]

mod protocol_support;

use std::sync::atomic::{AtomicBool, Ordering};

use iroh::endpoint::{RecvStream, SendStream};
use protocol_support::*;

const GROUP: usize = 64 * 1024;

fn bytes(seed: u32, len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

/// The fetched content file of `content` in `node`'s folder.
fn fetched_bytes(node: &Node, content: &[u8; 32]) -> Vec<u8> {
    let hex: String = content.iter().map(|byte| format!("{byte:02x}")).collect();
    let path = node
        .folder
        .root()
        .join(format!(".syncroh/tmp/content-{hex}"));
    std::fs::read(path).unwrap()
}

/// While B reuses its older file, a writer keeps sweeping over that file, giving each group
/// other bytes and then its own again, and truncating it to half and back. Whatever B reads,
/// it ends with exactly the new content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_file_changing_during_the_fetch_still_gives_the_content() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;
    let old = bytes(1, 16 * MIB);
    let mut new = old.clone();
    for group in [7, 70, 200] {
        new[group * GROUP] ^= 0xff;
    }
    let request = node_a.share("video.mp4", &new);
    let on_b = node_b.folder.root().join("video.mp4");
    std::fs::write(&on_b, &old).unwrap();
    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (started, writing) = std::sync::mpsc::channel();
    let writer = {
        let (stop, on_b, old) = (stop.clone(), on_b.clone(), old.clone());
        std::thread::spawn(move || sweep(&on_b, &old, &stop, started))
    };
    writing.recv().unwrap();
    let fetched = session.request_blocks("photos", &request).await.unwrap();
    stop.store(true, Ordering::Relaxed);
    assert!(writer.join().unwrap() > 0, "the writer never ran");
    assert!(
        fetched.reused <= (16 * MIB - 3 * GROUP) as u64,
        "{fetched:?}"
    );
    assert_eq!(fetched_bytes(&node_b, &request.content), new);
}

/// Until `stop`: gives every group of the file at `path` other bytes, then `old`'s again, and
/// truncates the file to half and writes it back. Says when the first group changed; returns
/// the sweeps done.
fn sweep(
    path: &std::path::Path,
    old: &[u8],
    stop: &AtomicBool,
    started: std::sync::mpsc::Sender<()>,
) -> usize {
    use std::os::unix::fs::FileExt;
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    let other = bytes(9, old.len());
    let mut sweeps = 0;
    while !stop.load(Ordering::Relaxed) {
        for source in [&other[..], old] {
            for offset in (0..old.len()).step_by(GROUP) {
                file.write_all_at(&source[offset..offset + GROUP], offset as u64)
                    .unwrap();
                let _ = started.send(());
            }
        }
        let half = old.len() / 2;
        file.set_len(half as u64).unwrap();
        file.write_all_at(&old[half..], half as u64).unwrap();
        sweeps += 1;
    }
    sweeps
}

/// A peer whose outboard does not chain up to the content's root: B refuses the outboard and
/// fetches the content whole, through the same peer, which relays honest blocks from A.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outboard_that_does_not_verify_leaves_a_whole_fetch() {
    let setup = Setup::new().await;
    let groups = (setup.request.size as usize).div_ceil(GROUP);
    let bad = Message::Outboard {
        size: setup.request.size,
        bytes: vec![7; (groups - 1) * 64],
    };
    let (fetched, served) = setup.fetch_through_x(Some(bad), false).await;
    assert_eq!(fetched.reused, 0);
    // One block stream per 1 MiB piece.
    assert_eq!(served, ["outboard", "blocks", "blocks", "blocks", "blocks"]);
    assert_eq!(
        fetched_bytes(&setup.node_b, &setup.request.content),
        setup.new
    );
}

/// Should the part file built on the older version not hash to the content in the end (here
/// it is damaged on disk once the reused groups are in), B fetches the content again whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_that_does_not_hash_is_fetched_again_whole() {
    let setup = Setup::new().await;
    let (fetched, served) = setup.fetch_through_x(None, true).await;
    assert_eq!(fetched.reused, 0);
    // The piece with the changed group, then the four pieces of the whole file.
    assert_eq!(
        served,
        ["outboard", "blocks", "blocks", "blocks", "blocks", "blocks"]
    );
    assert_eq!(
        fetched_bytes(&setup.node_b, &setup.request.content),
        setup.new
    );
}

/// A shares a 4 MiB file; B holds an older version with one group different; x, a member that
/// B fetches through, relays to A.
struct Setup {
    cluster: Cluster,
    devices: [Device; 3],
    node_a: Node,
    node_b: Node,
    request: BlockRequest,
    new: Vec<u8>,
}

impl Setup {
    async fn new() -> Setup {
        let devices = [
            Device::new("a", 2),
            Device::new("b", 3),
            Device::new("x", 4),
        ];
        let [a, b, x] = &devices;
        let cluster = Cluster::new(&[a, b, x], &[("photos", &[a, b, x])]);
        let (root, entries) = (cluster.root_fp(), cluster.entries());
        let node_a = node(a, root, &entries).await;
        let node_b = node(b, root, &entries).await;
        let old = bytes(5, 4 * MIB);
        let mut new = old.clone();
        new[3 * GROUP] ^= 0xff;
        let request = node_a.share("video.mp4", &new);
        std::fs::write(node_b.folder.root().join("video.mp4"), &old).unwrap();
        Setup {
            cluster,
            devices,
            node_a,
            node_b,
            request,
            new,
        }
    }

    /// B fetches through x, which answers outboard requests with `outboard` when given (else
    /// relays them) and, with `damage`, damages B's part file before relaying the first block
    /// request. Returns the fetch and what x served, in order.
    async fn fetch_through_x(
        &self,
        outboard: Option<Message>,
        damage: bool,
    ) -> (Fetched, Vec<&'static str>) {
        let [a, b, x] = &self.devices;
        let x_endpoint = endpoint(&x.secret).await;
        let a_addr = self.node_a.transport.endpoint().addr();
        let (upstream, accepted) = tokio::join!(
            dial_raw(&x_endpoint, x, a, a_addr, &self.cluster),
            self.node_a.accept_one()
        );
        let _a_side = accepted.unwrap();
        let (x_addr, x_fp) = (x_endpoint.addr(), x.fp());
        let (session, downstream) = tokio::join!(
            self.node_b.transport.connect_addr(&x_fp, x_addr),
            accept_raw(&x_endpoint, x, b, &self.cluster)
        );
        let session = session.unwrap();
        let relay = Relay {
            downstream,
            upstream,
            outboard,
            damage: damage.then(|| self.node_b.folder.root().join(".syncroh/tmp")),
        };
        let serving = tokio::spawn(relay.run());
        let fetched = session
            .request_blocks("photos", &self.request)
            .await
            .unwrap();
        session.close();
        (fetched, serving.await.unwrap())
    }
}

/// x dials `to` and runs a member's setup by hand: hello, then log heads and an empty request.
async fn dial_raw(
    endpoint: &Endpoint,
    me: &Device,
    to: &Device,
    addr: iroh::EndpointAddr,
    cluster: &Cluster,
) -> Connection {
    let conn = endpoint.connect(addr, ALPN).await.unwrap();
    let transcript = transcript(&conn, me, to, cluster);
    let hello = sign_hello(&me.key, &transcript, Role::Dialer, Version::CURRENT).unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &Message::Hello(hello))
        .await
        .unwrap();
    let Some(Message::Hello(theirs)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected a hello");
    };
    verify_hello(&theirs, &transcript, Role::Acceptor, Version::CURRENT).unwrap();
    exchange_logs(send, recv, cluster).await;
    conn
}

/// x accepts `from`'s connection and runs a member's setup by hand.
async fn accept_raw(
    endpoint: &Endpoint,
    me: &Device,
    from: &Device,
    cluster: &Cluster,
) -> Connection {
    let conn = endpoint
        .accept()
        .await
        .unwrap()
        .accept()
        .unwrap()
        .await
        .unwrap();
    assert_eq!(conn.alpn(), ALPN);
    let transcript = transcript(&conn, from, me, cluster);
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    let Some(Message::Hello(theirs)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected a hello");
    };
    verify_hello(&theirs, &transcript, Role::Dialer, Version::CURRENT).unwrap();
    let hello = sign_hello(&me.key, &transcript, Role::Acceptor, Version::CURRENT).unwrap();
    write_frame(&mut send, &Message::Hello(hello))
        .await
        .unwrap();
    exchange_logs(send, recv, cluster).await;
    conn
}

fn transcript(
    conn: &Connection,
    dialer: &Device,
    acceptor: &Device,
    cluster: &Cluster,
) -> Transcript {
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, ALPN, b"")
        .unwrap();
    let party = |device: &Device| Party {
        endpoint_id: device.endpoint_id(),
        device: device.fp(),
    };
    Transcript {
        exporter,
        dialer: party(dialer),
        acceptor: party(acceptor),
        cluster_id: cluster.root_fp(),
    }
}

/// Both sides hold the same log: heads, an empty request each, then the control stream is only
/// drained.
async fn exchange_logs(mut send: SendStream, mut recv: RecvStream, cluster: &Cluster) {
    let heads = cluster.log.heads();
    write_frame(&mut send, &Message::LogHeads { heads })
        .await
        .unwrap();
    write_frame(&mut send, &Message::LogRequest { have: None })
        .await
        .unwrap();
    assert!(matches!(
        read_frame(&mut recv).await.unwrap(),
        Some(Message::LogHeads { .. })
    ));
    assert!(matches!(
        read_frame(&mut recv).await.unwrap(),
        Some(Message::LogRequest { have: None })
    ));
    tokio::spawn(async move {
        let _send = send;
        while let Ok(Some(_)) = read_frame(&mut recv).await {}
    });
}

/// x's side of b's connection.
struct Relay {
    downstream: Connection,
    upstream: Connection,
    /// The answer to outboard requests, instead of relaying them.
    outboard: Option<Message>,
    /// B's tmp folder, whose part files are damaged once, before the first block request.
    damage: Option<std::path::PathBuf>,
}

impl Relay {
    /// Answers b's streams until b closes the connection; returns what it served, in order.
    async fn run(mut self) -> Vec<&'static str> {
        let mut served = Vec::new();
        while let Ok((mut send, mut recv)) = self.downstream.accept_bi().await {
            let request = read_frame(&mut recv).await.unwrap().unwrap();
            match (&request, &self.outboard) {
                (Message::GetOutboard { .. }, Some(answer)) => {
                    served.push("outboard");
                    write_frame(&mut send, answer).await.unwrap();
                }
                (Message::GetOutboard { .. }, None) => {
                    served.push("outboard");
                    self.forward(&request, &mut send).await;
                }
                (Message::GetBlocks { .. }, _) => {
                    served.push("blocks");
                    if let Some(tmp) = self.damage.take() {
                        damage_part_files(&tmp);
                    }
                    self.forward(&request, &mut send).await;
                }
                (other, _) => panic!("unexpected {other:?}"),
            }
            send.finish().unwrap();
            // Keep the stream until b read it all.
            let _ = send.stopped().await;
        }
        served
    }

    /// Sends `request` to a and every frame of its answer back to b.
    async fn forward(&self, request: &Message, send: &mut SendStream) {
        let (mut up_send, mut up_recv) = self.upstream.open_bi().await.unwrap();
        write_frame(&mut up_send, request).await.unwrap();
        up_send.finish().unwrap();
        while let Some(frame) = read_frame(&mut up_recv).await.unwrap() {
            write_frame(send, &frame).await.unwrap();
        }
    }
}

/// Flips the first byte of every part file in `tmp`.
fn damage_part_files(tmp: &std::path::Path) {
    use std::os::unix::fs::FileExt;
    let mut damaged = 0;
    for entry in std::fs::read_dir(tmp).unwrap() {
        let path = entry.unwrap().path();
        if !path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("part-")
        {
            continue;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut first = [0u8; 1];
        file.read_exact_at(&mut first, 0).unwrap();
        file.write_all_at(&[first[0] ^ 0xff], 0).unwrap();
        damaged += 1;
    }
    assert_eq!(damaged, 1);
}
