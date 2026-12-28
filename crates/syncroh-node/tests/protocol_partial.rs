// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sharing a file that is still being fetched, at the transport level: a device serves the
//! pieces it verified and says which they are, and devices that each hold a part finish from
//! each other. x is a member run by hand, so each test decides which pieces it gives out.

// The nodes here need folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod protocol_support;

use iroh::endpoint::SendStream;
use protocol_support::*;

/// Chunks in one piece.
const PIECE: u64 = 1024;

fn bytes(seed: u32, len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

/// a holds a file of 4 pieces; b and c have nothing.
struct Setup {
    devices: [Device; 5],
    cluster: Cluster,
    node_a: Node,
    node_b: Node,
    node_c: Node,
    request: BlockRequest,
    content: Vec<u8>,
}

impl Setup {
    async fn new() -> Setup {
        let devices = [
            Device::new("a", 2),
            Device::new("b", 3),
            Device::new("c", 4),
            Device::new("x", 5),
            Device::new("y", 6),
        ];
        let all: Vec<&Device> = devices.iter().collect();
        let [a, b, c, ..] = &devices;
        let cluster = Cluster::new(&all, &[("photos", &all)]);
        let (root, entries) = (cluster.root_fp(), cluster.entries());
        let node_a = node(a, root, &entries).await;
        let node_b = node(b, root, &entries).await;
        let node_c = node(c, root, &entries).await;
        let content = bytes(1, 4 * MIB);
        let request = node_a.share("video.mp4", &content);
        for fetcher in [&node_b, &node_c] {
            fetcher.fetches(request.content);
        }
        Setup {
            devices,
            cluster,
            node_a,
            node_b,
            node_c,
            request,
            content,
        }
    }

    /// The answer a gives to a request for `pieces`.
    async fn blocks(&self, pieces: &[u64]) -> Vec<Message> {
        let [a, _, _, x, _] = &self.devices;
        let endpoint = endpoint(&x.secret).await;
        let addr = self.node_a.transport.endpoint().addr();
        let (raw, accepted) = tokio::join!(
            dial_raw(&endpoint, x, a, addr, &self.cluster, Version::CURRENT),
            self.node_a.accept_one()
        );
        let _a_side = accepted.unwrap();
        let mut answer = Vec::new();
        for piece in pieces {
            answer.extend(ask(&raw.conn, &self.get(&[*piece])).await);
        }
        answer
    }

    /// A request for `pieces`, of which no two are adjacent.
    fn get(&self, pieces: &[u64]) -> Message {
        self.get_ranges(pieces.iter().map(|piece| (*piece, piece + 1)))
    }

    /// A request for half-open ranges of pieces.
    fn get_ranges(&self, ranges: impl IntoIterator<Item = (u64, u64)>) -> Message {
        Message::GetBlocks {
            folder: "photos".to_owned(),
            content: self.request.content,
            ranges: ranges
                .into_iter()
                .map(|(start, end)| (start * PIECE, end * PIECE))
                .collect(),
        }
    }

    /// `node` of `device` dials x.
    async fn connect_x(&self, node: &Node, device: &Device) -> (Endpoint, Session, RawPeer) {
        let x = &self.devices[3];
        let (x_fp, x_endpoint) = (x.fp(), endpoint(&x.secret).await);
        let (session, raw) = tokio::join!(
            node.transport.connect_addr(&x_fp, x_endpoint.addr()),
            accept_raw(&x_endpoint, x, device, &self.cluster, Version::CURRENT)
        );
        (x_endpoint, session.unwrap(), raw)
    }

    /// `fetcher` starts to fetch from x, which gives it only `pieces` and keeps it waiting
    /// for the others. Returns once the fetcher serves them.
    async fn fetch_only(&self, fetcher: &Node, device: &Device, pieces: &[u64]) -> Interrupted {
        let (x_endpoint, session, raw) = self.connect_x(fetcher, device).await;
        let mut answers = Vec::new();
        for piece in pieces {
            answers.push((*piece, self.blocks(&[*piece]).await));
        }
        let request = self.request.clone();
        let fetching =
            tokio::spawn(async move { session.request_blocks("photos", &request).await });
        let mut open = Vec::new();
        let mut given = 0;
        while given < pieces.len() {
            let (piece, mut send) = next_request(&raw).await;
            match answers.iter().find(|(given, _)| *given == piece) {
                Some((_, frames)) => {
                    give(&mut send, frames).await;
                    given += 1;
                }
                None => open.push((piece, send)),
            }
        }
        let served = async {
            for piece in pieces {
                while !matches!(
                    ask(&raw.conn, &self.get(&[*piece])).await[..],
                    [Message::Blocks { .. }, Message::BlocksEnd]
                ) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        tokio::time::timeout(WAIT, served).await.unwrap();
        Interrupted {
            raw,
            fetching,
            _endpoint: x_endpoint,
            open,
        }
    }
}

/// A fetch that waits for pieces x does not give.
struct Interrupted {
    raw: RawPeer,
    fetching: tokio::task::JoinHandle<Result<Fetched, TransferError>>,
    _endpoint: Endpoint,
    /// The pieces x was asked for and did not give, with the streams they were asked on.
    open: Vec<(u64, SendStream)>,
}

async fn give(send: &mut SendStream, frames: &[Message]) {
    for frame in frames {
        write_frame(send, frame).await.unwrap();
    }
    send.finish().unwrap();
}

/// The piece x is asked for next, and the stream to answer on.
async fn next_request(raw: &RawPeer) -> (u64, SendStream) {
    let (send, mut recv) = raw.conn.accept_bi().await.unwrap();
    let Some(Message::GetBlocks { ranges, .. }) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected a block request");
    };
    let piece = ranges[0].0 / PIECE;
    assert_eq!(ranges, [(piece * PIECE, (piece + 1) * PIECE)]);
    (piece, send)
}

impl Interrupted {
    /// x gives `piece` after all.
    async fn give(&mut self, piece: u64, frames: &[Message]) {
        while !self.open.iter().any(|(asked, _)| *asked == piece) {
            self.open.push(next_request(&self.raw).await);
        }
        for (asked, send) in &mut self.open {
            if *asked == piece {
                give(send, frames).await;
            }
        }
    }

    /// x goes away, which ends the attempt. It never heard of the pieces it sent itself.
    async fn end(mut self) {
        while let Ok(message) = self.raw.control.try_recv() {
            assert!(!matches!(message, Message::Held { .. }), "{message:?}");
        }
        self.raw.conn.close(0u32.into(), b"gone");
        let ended = tokio::time::timeout(WAIT, self.fetching).await.unwrap();
        assert!(
            matches!(
                ended.unwrap(),
                Err(TransferError::Connection(_) | TransferError::Frame(_))
            ),
            "the fetch should end with x"
        );
    }
}

/// `member`, run by hand, dials b over `version`.
async fn dial_b(setup: &Setup, member: &Device, version: Version) -> (Endpoint, RawPeer) {
    let b = &setup.devices[1];
    let endpoint = endpoint_speaking(&member.secret, version).await;
    let addr = setup.node_b.transport.endpoint().addr();
    let (raw, accepted) = tokio::join!(
        dial_raw(&endpoint, member, b, addr, &setup.cluster, version),
        setup.node_b.accept_one()
    );
    accepted.unwrap();
    (endpoint, raw)
}

/// The ranges in the next `Held` on the control stream.
async fn next_held(raw: &mut RawPeer) -> Vec<(u64, u64)> {
    loop {
        let message = tokio::time::timeout(WAIT, raw.control.recv())
            .await
            .expect("an announcement in time")
            .expect("an open control stream");
        if let Message::Held { ranges, .. } = message {
            return ranges;
        }
    }
}

/// b, which x gave pieces 0 and 2 of 4, announces them to another member as they arrive,
/// serves them just as a does, and answers a request for another piece with what it holds. A
/// member on `syncroh/3` gets the same pieces and refusals, but never the message its version
/// lacks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_fetch_serves_and_names_its_pieces() {
    let setup = Setup::new().await;
    let [_, b, c, _, y] = &setup.devices;
    let (_endpoint, mut other) = dial_b(&setup, c, Version::CURRENT).await;
    let (_older_endpoint, mut older) = dial_b(&setup, y, Version::V3).await;
    let fetch = setup.fetch_only(&setup.node_b, b, &[0, 2]).await;

    let mut announced = HashSet::new();
    while announced.len() < 2 {
        for (start, end) in next_held(&mut other).await {
            announced.extend(start / PIECE..end / PIECE);
        }
    }
    assert_eq!(announced, HashSet::from([0, 2]));

    let held = |ranges: Vec<(u64, u64)>| Message::Held {
        folder: "photos".to_owned(),
        content: setup.request.content,
        ranges,
    };
    let from_a = setup.blocks(&[0, 2]).await;
    let mut from_b = ask(&other.conn, &setup.get(&[0])).await;
    from_b.extend(ask(&other.conn, &setup.get(&[2])).await);
    assert!(from_b == from_a, "b serves other bytes than a");
    let refused = [
        held(vec![(0, PIECE), (2 * PIECE, 3 * PIECE)]),
        Message::BlocksRefused(BlocksRefusal::Fetching),
    ];
    assert_eq!(ask(&other.conn, &setup.get(&[1])).await, refused);
    // Not a part of what was asked for either.
    assert_eq!(ask(&other.conn, &setup.get_ranges([(2, 4)])).await, refused);

    let first = ask(&older.conn, &setup.get(&[0])).await;
    assert!(
        first == from_a[..first.len()],
        "b serves other bytes than a"
    );
    assert_eq!(
        ask(&older.conn, &setup.get(&[1])).await,
        [Message::BlocksRefused(BlocksRefusal::Fetching)]
    );
    while let Ok(message) = older.control.try_recv() {
        assert!(!matches!(message, Message::Held { .. }), "{message:?}");
    }
    fetch.end().await;
}

/// The part file b fetches into.
fn part_file(setup: &Setup) -> std::path::PathBuf {
    std::fs::read_dir(setup.node_b.folder.root().join(".syncroh/tmp"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains("part-"))
        .unwrap()
}

/// b stops the folder while a fetch into it runs on: it neither serves nor announces what the
/// fetch still brings. Once the folder runs again, b names only pieces it can serve: those that
/// came since, not the earlier ones, whose hash pairs went with the folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_folder_shares_nothing_and_a_restarted_one_only_what_it_can() {
    let setup = Setup::new().await;
    let [_, b, c, ..] = &setup.devices;
    let (_endpoint, mut other) = dial_b(&setup, c, Version::CURRENT).await;
    let mut fetch = setup.fetch_only(&setup.node_b, b, &[0]).await;
    assert_eq!(next_held(&mut other).await, [(0, PIECE)]);
    setup.node_b.transport.remove_folder("photos");

    fetch.give(1, &setup.blocks(&[1]).await).await;
    let part = part_file(&setup);
    let arrived = async {
        while std::fs::read(&part).unwrap().get(MIB..2 * MIB) != Some(&setup.content[MIB..2 * MIB])
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Long enough for an announcement, which would follow at once.
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    tokio::time::timeout(WAIT, arrived).await.unwrap();
    while let Ok(message) = other.control.try_recv() {
        assert!(!matches!(message, Message::Held { .. }), "{message:?}");
    }
    assert_eq!(
        ask(&other.conn, &setup.get(&[0])).await,
        [Message::BlocksRefused(BlocksRefusal::NotFound)]
    );
    fetch.end().await;

    let folder = setup.node_b.folder.clone();
    setup.node_b.transport.add_folder("photos", folder);
    let fetch = setup.fetch_only(&setup.node_b, b, &[3]).await;
    let held = Message::Held {
        folder: "photos".to_owned(),
        content: setup.request.content,
        ranges: vec![(3 * PIECE, 4 * PIECE)],
    };
    let refused = Message::BlocksRefused(BlocksRefusal::Fetching);
    assert_eq!(ask(&other.conn, &setup.get(&[0])).await, [held, refused]);
    fetch.end().await;
}

/// b and c each got half of the file before its only holder went away. They finish it from
/// each other, though neither ever holds it whole while the other asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_halves_make_the_file_without_its_holder() {
    let setup = Setup::new().await;
    let [_, b, c, ..] = &setup.devices;
    let first = setup.fetch_only(&setup.node_b, b, &[0, 3]).await;
    first.end().await;
    let second = setup.fetch_only(&setup.node_c, c, &[1, 2]).await;
    second.end().await;

    let (b_to_c, c_to_b) = tokio::join!(
        setup.node_b.connect(c, &setup.node_c),
        setup.node_c.accept_one()
    );
    let (b_to_c, c_to_b) = (b_to_c.unwrap(), c_to_b.unwrap());
    let (on_b, on_c) = tokio::join!(
        b_to_c.request_blocks("photos", &setup.request),
        c_to_b.request_blocks("photos", &setup.request)
    );
    for (fetched, node) in [(on_b, &setup.node_b), (on_c, &setup.node_c)] {
        assert_eq!(fetched.unwrap().resumed_from, 2 * MIB as u64);
        assert!(node.folder.has_content(&setup.request.content).unwrap());
    }
}

/// b's part file changes on disk after its pieces verified: b refuses the damaged piece rather
/// than pass it on, and still serves the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_part_file_is_not_passed_on() {
    let setup = Setup::new().await;
    let [_, b, c, ..] = &setup.devices;
    let (_endpoint, other) = dial_b(&setup, c, Version::CURRENT).await;
    let fetch = setup.fetch_only(&setup.node_b, b, &[0, 2]).await;
    let part = part_file(&setup);
    let mut damaged = std::fs::read(&part).unwrap();
    assert_eq!(damaged[..MIB], setup.content[..MIB]);
    damaged[100_000] ^= 1;
    std::fs::write(&part, damaged).unwrap();

    assert_eq!(
        ask(&other.conn, &setup.get(&[0])).await,
        [Message::BlocksRefused(BlocksRefusal::Fetching)]
    );
    assert!(ask(&other.conn, &setup.get(&[2])).await == setup.blocks(&[2]).await);
    fetch.end().await;
}

/// b asks a peer that gives nothing: one that holds nothing yet, one that claims every piece,
/// one that always claims the pieces it was not asked for just now, and one whose answers just
/// end, which b does not ask again. Each is tried also when it goes
/// on claiming every piece on the control stream. All end the attempt soon, after few requests,
/// rather than being asked again and again or keeping it waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_with_nothing_to_give_ends_the_attempt() {
    /// Ranges of pieces claimed by a peer asked for one; `None` for an answer that just ends.
    type Claims = fn(u64) -> Option<Vec<(u64, u64)>>;
    let claims: [(&str, Claims); 4] = [
        ("no answer", |_| None),
        ("nothing", |_| Some(vec![])),
        ("everything", |_| Some(vec![(0, 4)])),
        ("the others", |asked| {
            let others = [(0, asked), (asked + 1, 4)];
            Some(others.into_iter().filter(|(from, to)| from < to).collect())
        }),
    ];
    let setup = Setup::new().await;
    let b = &setup.devices[1];
    for ((what, claims), insists) in claims
        .into_iter()
        .flat_map(|claims| [(claims, false), (claims, true)])
    {
        let (_endpoint, session, raw) = setup.connect_x(&setup.node_b, b).await;
        let (conn, content) = (raw.conn.clone(), setup.request.content);
        let mut control = raw.send;
        let claiming = tokio::spawn(async move {
            let all = Message::Held {
                folder: "photos".to_owned(),
                content,
                ranges: vec![(0, 4 * PIECE)],
            };
            while insists && write_frame(&mut control, &all).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            control
        });
        let requests = tokio::spawn(async move {
            let mut requests = 0;
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Some(Message::GetBlocks { ranges, .. }) = read_frame(&mut recv).await.unwrap()
                else {
                    panic!("expected a block request");
                };
                requests += 1;
                let mut answer = Vec::new();
                match claims(ranges[0].0 / PIECE) {
                    None => answer.push(Message::BlocksEnd),
                    Some(claimed) => {
                        let ranges = claimed.iter().map(|(from, to)| (from * PIECE, to * PIECE));
                        if !claimed.is_empty() {
                            answer.push(Message::Held {
                                folder: "photos".to_owned(),
                                content,
                                ranges: ranges.collect(),
                            });
                        }
                        answer.push(Message::BlocksRefused(BlocksRefusal::Fetching));
                    }
                }
                give(&mut send, &answer).await;
            }
            requests
        });
        let fetched = tokio::time::timeout(
            Duration::from_secs(5),
            session.request_blocks("photos", &setup.request),
        );
        let error = fetched.await.expect("an answer soon").unwrap_err();
        assert!(
            matches!(
                error,
                TransferError::StillFetching { .. } | TransferError::Incomplete
            ),
            "claiming {what}: {error:?}"
        );
        session.close();
        claiming.abort();
        let requests = requests.await.unwrap();
        assert!(
            (4..=8).contains(&requests),
            "claiming {what}: {requests} requests for 4 pieces"
        );
    }
}
