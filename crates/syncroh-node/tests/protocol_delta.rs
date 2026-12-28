// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-place delta (M4 decision 4) at the transport level: reused groups are checked as they
//! are written, so an older file that changes during the fetch, or a peer's outboard that does
//! not verify, still ends in exactly the content asked for.

mod protocol_support;

use std::sync::atomic::{AtomicBool, Ordering};

use iroh::endpoint::SendStream;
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
fn write_at(file: &std::fs::File, data: &[u8], offset: u64) {
    #[cfg(unix)]
    std::os::unix::fs::FileExt::write_all_at(file, data, offset).unwrap();
    #[cfg(windows)]
    assert_eq!(
        std::os::windows::fs::FileExt::seek_write(file, data, offset).unwrap(),
        data.len()
    );
}

fn sweep(
    path: &std::path::Path,
    old: &[u8],
    stop: &AtomicBool,
    started: std::sync::mpsc::Sender<()>,
) -> usize {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    let other = bytes(9, old.len());
    let mut sweeps = 0;
    while !stop.load(Ordering::Relaxed) {
        for source in [&other[..], old] {
            for offset in (0..old.len()).step_by(GROUP) {
                write_at(&file, &source[offset..offset + GROUP], offset as u64);
                let _ = started.send(());
            }
        }
        let half = old.len() / 2;
        file.set_len(half as u64).unwrap();
        write_at(&file, &old[half..], half as u64);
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
    assert_eq!(fetched.unwrap().reused, 0);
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
    assert_eq!(fetched.unwrap().reused, 0);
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

/// B, still fetching an edit through x, gives C the outboard as soon as it has it, so C too keeps
/// what its older file holds and takes only the changed group. Until then C takes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_still_fetching_an_edit_tells_what_changed() {
    let setup = Setup::new().await;
    let kept = setup.request.size - GROUP as u64;
    setup.node_b.fetches(setup.request.content);
    let (session, relay) = setup.connect_through_x(None, false).await;
    let (c_to_b, _b_side) = tokio::join!(
        setup.node_c.connect(&setup.devices[1], &setup.node_b),
        setup.node_b.accept_one()
    );
    let c_to_b = c_to_b.unwrap();
    let on_c = || c_to_b.request_blocks("photos", &setup.request);

    let request = setup.request.clone();
    let on_b = tokio::spawn(async move { session.request_blocks("photos", &request).await });
    let (asked, send) = relay.next().await.unwrap();
    assert!(matches!(asked, Message::GetOutboard { .. }), "{asked:?}");
    let early = on_c().await.unwrap_err();
    assert!(
        matches!(early, TransferError::StillFetching { .. }),
        "{early:?}"
    );
    relay.relay(&asked, send).await;

    let (asked, send) = relay.next().await.unwrap();
    assert!(matches!(asked, Message::GetBlocks { .. }), "{asked:?}");
    let waiting = on_c().await.unwrap_err();
    assert!(
        matches!(waiting, TransferError::StillFetching { .. }),
        "{waiting:?}"
    );
    relay.relay(&asked, send).await;
    assert_eq!(on_b.await.unwrap().unwrap().reused, kept);

    assert_eq!(on_c().await.unwrap().resumed_from, kept);
    assert_eq!(
        fetched_bytes(&setup.node_c, &setup.request.content),
        setup.new
    );
}

/// B's folder restarts in the middle of an edit, which drops the outboard it had. B gets it
/// again with the next attempt, and so can give it to C as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_folder_gives_the_outboard_again() {
    let setup = Setup::new().await;
    let kept = setup.request.size - GROUP as u64;
    setup.node_b.fetches(setup.request.content);
    let fetch = |session: Session| {
        let request = setup.request.clone();
        tokio::spawn(async move { session.request_blocks("photos", &request).await })
    };
    let (session, relay) = setup.connect_through_x(None, false).await;
    let interrupted = fetch(session);
    let (asked, send) = relay.next().await.unwrap();
    relay.relay(&asked, send).await;
    let (asked, _unanswered) = relay.next().await.unwrap();
    assert!(matches!(asked, Message::GetBlocks { .. }), "{asked:?}");
    relay.downstream.close(0u32.into(), b"gone");
    interrupted.await.unwrap().unwrap_err();
    setup.node_b.transport.remove_folder("photos");
    let folder = setup.node_b.folder.clone();
    setup.node_b.transport.add_folder("photos", folder);

    let (session, relay) = setup.connect_through_x(None, false).await;
    let resumed = fetch(session);
    let (asked, send) = relay.next().await.unwrap();
    assert!(matches!(asked, Message::GetOutboard { .. }), "{asked:?}");
    relay.relay(&asked, send).await;
    let (asked, send) = relay.next().await.unwrap();
    let (c_to_b, _b_side) = tokio::join!(
        setup.node_c.connect(&setup.devices[1], &setup.node_b),
        setup.node_b.accept_one()
    );
    let c_to_b = c_to_b.unwrap();
    let waiting = c_to_b.request_blocks("photos", &setup.request).await;
    assert!(
        matches!(waiting, Err(TransferError::StillFetching { .. })),
        "{waiting:?}"
    );
    relay.relay(&asked, send).await;
    assert_eq!(resumed.await.unwrap().unwrap().resumed_from, kept);
    let on_c = c_to_b.request_blocks("photos", &setup.request).await;
    assert_eq!(on_c.unwrap().resumed_from, kept);
}

/// A peer that is still fetching an edit and cannot give the outboard yet is not asked for
/// blocks: they would be the whole file. Once a part of the file came without the outboard, B
/// does not wait for it, since two devices could wait for each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_wait_for_the_outboard_of_a_peer_still_fetching() {
    let setup = Setup::new().await;
    let refused = |reason| Some(Message::OutboardRefused { reason });
    let fetching = refused(BlocksRefusal::Fetching);
    let (fetched, served) = setup.fetch_through_x(fetching.clone(), false).await;
    assert!(
        matches!(fetched, Err(TransferError::StillFetching { .. })),
        "{fetched:?}"
    );
    assert_eq!(served, ["outboard"]);

    let (session, relay) = setup
        .connect_through_x(refused(BlocksRefusal::Unavailable), false)
        .await;
    let request = setup.request.clone();
    let interrupted = tokio::spawn(async move { session.request_blocks("photos", &request).await });
    for _ in 0..2 {
        let (asked, send) = relay.next().await.unwrap();
        relay.relay(&asked, send).await;
    }
    relay.downstream.close(0u32.into(), b"gone");
    interrupted.await.unwrap().unwrap_err();

    let (fetched, served) = setup.fetch_through_x(fetching, false).await;
    assert_eq!(fetched.unwrap().resumed_from, MIB as u64);
    assert_eq!(served, ["outboard", "blocks", "blocks", "blocks"]);
}

/// Peers that each hold a part of an edit may never get its outboard, once the only holder of it
/// all is gone. So B, which has the older file and none of the edit, asks for blocks in the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outboard_that_never_comes_does_not_hold_up_a_fetch_for_ever() {
    let setup = Setup::new().await;
    let refused = Message::OutboardRefused {
        reason: BlocksRefusal::Fetching,
    };
    let (session, relay) = setup.connect_through_x(Some(refused), false).await;
    let _serving = tokio::spawn(relay.run());
    let mut waits = 0;
    let fetched = loop {
        match session.request_blocks("photos", &setup.request).await {
            Err(TransferError::StillFetching { .. }) if waits < 50 => waits += 1,
            fetched => break fetched.unwrap(),
        }
    };
    assert!(waits > 1, "{waits} waits");
    assert_eq!(fetched.reused, 0);
    assert_eq!(
        fetched_bytes(&setup.node_b, &setup.request.content),
        setup.new
    );
}

/// A shares a 4 MiB file; B and C hold an older version with one group different; x, a member
/// that B fetches through, relays to A.
struct Setup {
    cluster: Cluster,
    devices: [Device; 4],
    node_a: Node,
    node_b: Node,
    node_c: Node,
    request: BlockRequest,
    new: Vec<u8>,
}

impl Setup {
    async fn new() -> Setup {
        let devices = [
            Device::new("a", 2),
            Device::new("b", 3),
            Device::new("x", 4),
            Device::new("c", 5),
        ];
        let [a, b, _, c] = &devices;
        let all: Vec<&Device> = devices.iter().collect();
        let cluster = Cluster::new(&all, &[("photos", &all)]);
        let (root, entries) = (cluster.root_fp(), cluster.entries());
        let node_a = node(a, root, &entries).await;
        let node_b = node(b, root, &entries).await;
        let node_c = node(c, root, &entries).await;
        let old = bytes(5, 4 * MIB);
        let mut new = old.clone();
        new[3 * GROUP] ^= 0xff;
        let request = node_a.share("video.mp4", &new);
        for node in [&node_b, &node_c] {
            std::fs::write(node.folder.root().join("video.mp4"), &old).unwrap();
        }
        Setup {
            cluster,
            devices,
            node_a,
            node_b,
            node_c,
            request,
            new,
        }
    }

    /// B connects to x, which answers outboard requests with `outboard` when given (else relays
    /// them) and, with `damage`, damages B's part file before relaying the first block request.
    async fn connect_through_x(&self, outboard: Option<Message>, damage: bool) -> (Session, Relay) {
        let [a, b, x, _] = &self.devices;
        let x_endpoint = endpoint(&x.secret).await;
        let a_addr = self.node_a.transport.endpoint().addr();
        let (upstream, accepted) = tokio::join!(
            dial_raw(&x_endpoint, x, a, a_addr, &self.cluster, Version::CURRENT),
            self.node_a.accept_one()
        );
        let (x_addr, x_fp) = (x_endpoint.addr(), x.fp());
        let (session, downstream) = tokio::join!(
            self.node_b.transport.connect_addr(&x_fp, x_addr),
            accept_raw(&x_endpoint, x, b, &self.cluster, Version::CURRENT)
        );
        let relay = Relay {
            downstream: downstream.conn.clone(),
            upstream: upstream.conn.clone(),
            outboard,
            damage: damage.then(|| self.node_b.folder.root().join(".syncroh/tmp")),
            _open: (x_endpoint, accepted.unwrap(), upstream, downstream),
        };
        (session.unwrap(), relay)
    }

    /// B fetches through x ([`Setup::connect_through_x`]). Returns the fetch and what x served,
    /// in order.
    async fn fetch_through_x(
        &self,
        outboard: Option<Message>,
        damage: bool,
    ) -> (Result<Fetched, TransferError>, Vec<&'static str>) {
        let (session, relay) = self.connect_through_x(outboard, damage).await;
        let serving = tokio::spawn(relay.run());
        let fetched = session.request_blocks("photos", &self.request).await;
        session.close();
        (fetched, serving.await.unwrap())
    }
}

/// x's side of b's connection.
struct Relay {
    downstream: Connection,
    upstream: Connection,
    /// The answer to outboard requests, instead of relaying them.
    outboard: Option<Message>,
    /// B's tmp folder, whose part files are damaged once, before the first block request.
    damage: Option<std::path::PathBuf>,
    /// What must stay open meanwhile.
    _open: (Endpoint, Session, RawPeer, RawPeer),
}

impl Relay {
    /// The next request of b and the stream to answer on; `None` once b closed the connection.
    async fn next(&self) -> Option<(Message, SendStream)> {
        let (send, mut recv) = self.downstream.accept_bi().await.ok()?;
        Some((read_frame(&mut recv).await.unwrap().unwrap(), send))
    }

    /// Answers b's streams until b closes the connection; returns what it served, in order.
    async fn run(mut self) -> Vec<&'static str> {
        let mut served = Vec::new();
        while let Some((request, send)) = self.next().await {
            served.push(match &request {
                Message::GetOutboard { .. } => "outboard",
                Message::GetBlocks { .. } => {
                    if let Some(tmp) = self.damage.take() {
                        damage_part_files(&tmp);
                    }
                    "blocks"
                }
                other => panic!("unexpected {other:?}"),
            });
            self.relay(&request, send).await;
        }
        served
    }

    /// Answers one request.
    async fn relay(&self, request: &Message, mut send: SendStream) {
        match (request, &self.outboard) {
            (Message::GetOutboard { .. }, Some(answer)) => {
                write_frame(&mut send, answer).await.unwrap();
            }
            _ => self.forward(request, &mut send).await,
        }
        send.finish().unwrap();
        // Keep the stream until b read it all.
        let _ = send.stopped().await;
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
    use std::io::Read;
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
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut first = [0u8; 1];
        file.read_exact(&mut first).unwrap();
        write_at(&file, &[first[0] ^ 0xff], 0);
        damaged += 1;
    }
    assert_eq!(damaged, 1);
}
