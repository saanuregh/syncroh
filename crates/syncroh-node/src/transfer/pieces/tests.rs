// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::path::Path;
use std::time::Duration;

use tokio::sync::mpsc;

use super::super::queue::whole_pieces;
use super::super::test_peer::{TestPeer, peer};
use super::*;
use crate::storage::{FolderSettings, MemFs, Storage};

const GROUP: u64 = 64 * 1024;

/// Chunk ranges of 64 KiB groups `first..end`.
fn groups(first: u64, end: u64) -> ChunkRanges {
    let per_group = GROUP / CHUNK_BYTES;
    ChunkRanges::from(ChunkNum(first * per_group)..ChunkNum(end * per_group))
}

fn pending(queue: &PieceQueue) -> Vec<Piece> {
    queue.pending.iter().copied().collect()
}

/// 3.5 pieces.
fn chunks() -> ChunkNum {
    ChunkNum(3 * PIECE_CHUNKS + PIECE_CHUNKS / 2)
}

#[test]
fn the_queue_holds_every_piece_with_something_missing() {
    let missing = &ChunkRanges::from(ChunkNum(0)..chunks()) - &piece_chunks(1, chunks());
    let queue = PieceQueue::new(&missing, chunks());
    assert_eq!(pending(&queue), [0, 2, 3]);
    assert_eq!(
        piece_chunks(3, chunks()),
        ChunkRanges::from(ChunkNum(3 * PIECE_CHUNKS)..chunks())
    );
    assert_eq!(peers_for(0), 1);
    assert_eq!(peers_for(PIECE_BYTES), 1);
    assert_eq!(peers_for(PIECE_BYTES + 1), 2);
    assert_eq!(peers_for(100 * PIECE_BYTES), MAX_PEERS_PER_FETCH);
}

/// Once nothing waits, an idle peer copies the piece in flight longest that it does not hold,
/// up to two copies of a piece.
#[test]
fn the_endgame_copies_the_oldest_piece_a_peer_does_not_hold() {
    let all = ChunkRanges::from(ChunkNum(0)..ChunkNum(2 * PIECE_CHUNKS));
    let mut queue = PieceQueue::new(&all, ChunkNum(2 * PIECE_CHUNKS));
    let t0 = Instant::now();
    assert_eq!(queue.next_for(&peer(1), |_| false), Some(0));
    queue.start(0, 1, peer(1), t0);
    assert_eq!(queue.next_for(&peer(2), |_| false), Some(1));
    queue.start(1, 2, peer(2), t0 + Duration::from_secs(1));

    assert_eq!(
        queue.next_for(&peer(3), |_| false),
        Some(0),
        "the oldest piece first"
    );
    assert_eq!(
        queue.next_for(&peer(1), |_| false),
        Some(1),
        "not a piece the peer holds"
    );
    queue.start(0, 3, peer(3), t0 + Duration::from_secs(2));
    assert_eq!(
        queue.next_for(&peer(4), |_| false),
        Some(1),
        "piece 0 has two copies"
    );
    queue.start(1, 4, peer(4), t0 + Duration::from_secs(3));
    assert_eq!(queue.next_for(&peer(5), |_| false), None);

    // The first copy of piece 0 verified: it leaves the queue, and later copies with it.
    queue.complete(0);
    assert_eq!(queue.next_for(&peer(5), |_| false), None);
    queue.release(0, 3);
    assert_eq!(
        pending(&queue),
        Vec::<Piece>::new(),
        "piece 0 does not come back"
    );
    queue.release(1, 2);
    assert_eq!(
        pending(&queue),
        Vec::<Piece>::new(),
        "piece 1 is still held"
    );
    queue.release(1, 4);
    assert_eq!(pending(&queue), [1], "nobody holds piece 1 any more");
    queue.complete(1);
    assert!(queue.is_done());
}

/// Of a peer that holds everything, pieces that a peer still fetching announced are asked last;
/// such a peer is asked only for those, and in the endgame copies only those.
#[test]
fn announced_pieces_go_to_the_peer_that_announced_them() {
    let all = ChunkRanges::from(ChunkNum(0)..chunks());
    let mut queue = PieceQueue::new(&all, chunks());
    let announced = BTreeSet::from([0, 2]);
    let next_of_all =
        |queue: &PieceQueue| queue.next_for(&peer(1), |piece| announced.contains(&piece));
    let now = Instant::now();

    assert_eq!(next_of_all(&queue), Some(1));
    assert_eq!(queue.next_among(&peer(2), &announced), Some(0));
    queue.start(1, 1, peer(1), now);
    queue.start(0, 2, peer(2), now);
    assert_eq!(next_of_all(&queue), Some(3));
    queue.start(3, 3, peer(1), now);
    assert_eq!(next_of_all(&queue), Some(2), "nothing else waits");
    queue.start(2, 4, peer(1), now);

    // Nothing waits: piece 2 is the only one it holds that is in flight from another peer.
    assert_eq!(queue.next_among(&peer(2), &announced), Some(2));
    assert_eq!(queue.next_among(&peer(2), &BTreeSet::from([0])), None);
    assert_eq!(queue.next_among(&peer(3), &BTreeSet::new()), None);
}

/// Devices fetching the same content each start with pieces of their own, which together are
/// all of them, and go on with another's from the end it reaches last.
#[test]
fn fetching_devices_split_the_pieces() {
    let end = ChunkNum(64 * PIECE_CHUNKS);
    let order = |me: u8, others: &[u8]| {
        let mut queue = PieceQueue::new(&ChunkRanges::from(ChunkNum(0)..end), end);
        queue.share_out(&peer(me), &others.iter().copied().map(peer).collect());
        pending(&queue)
    };
    let mut backwards = order(2, &[1]);
    backwards.reverse();
    assert_eq!(order(1, &[2]), backwards);

    let firsts: Vec<Vec<Piece>> = [(1, [2, 3]), (2, [3, 1]), (3, [1, 2])]
        .map(|(me, others)| order(me, &others)[..12].to_vec())
        .into();
    let different: BTreeSet<Piece> = firsts.iter().flatten().copied().collect();
    assert_eq!(different.len(), 36, "{firsts:?}");
}

/// Only pieces covered whole count, and the last one may be shorter than the others.
#[test]
fn ranges_shrink_to_whole_pieces() {
    let last = 3 * PIECE_CHUNKS;
    let ranges = &ChunkRanges::from(ChunkNum(PIECE_CHUNKS / 2)..ChunkNum(2 * PIECE_CHUNKS + 7))
        | &ChunkRanges::from(ChunkNum(last)..chunks());
    let whole = &piece_chunks(1, chunks()) | &piece_chunks(3, chunks());
    assert_eq!(whole_pieces(&ranges, chunks()), whole);
    assert_eq!(pieces_within(&ranges, chunks()).collect::<Vec<_>>(), [1, 3]);
    assert!(whole_pieces(&ChunkRanges::empty(), chunks()).is_empty());
}

/// A peer that leaves gives up its pieces: those nobody else holds wait again, first, in order.
#[test]
fn a_leaving_peer_returns_the_pieces_only_it_held() {
    let all = ChunkRanges::from(ChunkNum(0)..chunks());
    let mut queue = PieceQueue::new(&all, chunks());
    let now = Instant::now();
    queue.start(0, 1, peer(1), now);
    queue.start(1, 2, peer(1), now);
    queue.start(2, 3, peer(2), now);
    queue.start(1, 4, peer(2), now);
    assert_eq!(pending(&queue), [3]);

    queue.drop_peer(&peer(1));
    assert_eq!(
        pending(&queue),
        [0, 3],
        "piece 1 still has peer 2's request"
    );
    assert_eq!(queue.next_for(&peer(3), |_| false), Some(0));
}

/// Devices that still fetch the content are asked up to [`MAX_PEERS_PER_FETCH`] at once, also
/// when one that announced a piece only now comes before those already asked.
#[tokio::test]
async fn four_fetching_peers_carry_requests_at_most() {
    let mut peers = Vec::new();
    for n in 1..=5 {
        peers.push(TestPeer::connect(n).await);
    }
    let mut crew = Crew::new(mpsc::unbounded_channel().1, MAX_PEERS_PER_FETCH);
    let announce = |crew: &mut Crew, of: &TestPeer, piece| {
        let held = ChunkRanges::empty();
        crew.join(of.source.clone());
        crew.lacks(
            of.source.peer,
            9,
            false,
            BTreeSet::from([piece]),
            TransferError::StillFetching { held },
        );
    };
    let fs = MemFs::new();
    let root = Path::new("/folder");
    fs.user_create_dir(root, ".syncroh").unwrap();
    let folder = fs.open_folder(root, FolderSettings::default()).unwrap();
    let temp = folder.create_temp().unwrap();
    let part = Arc::new(PartFile::new(temp, ChunkRanges::empty()));
    let tree = BaoTree::new(10 * PIECE_BYTES, super::super::block_size());
    let job = Job {
        folder_id: "f".to_owned(),
        content: [1; 32],
        tree,
        holding: None,
    };
    let all = ChunkRanges::from(ChunkNum(0)..tree.chunks());
    let mut fetch = Requests {
        job: &job,
        part: &part,
        queue: PieceQueue::new(&all, tree.chunks()),
        tasks: JoinSet::new(),
        open: HashMap::new(),
        last: 0,
    };

    for (piece, later) in (1..).zip(&peers[1..]) {
        announce(&mut crew, later, piece);
    }
    fetch.ask(&crew, &ChunkRanges::empty());
    announce(&mut crew, &peers[0], 0);
    fetch.ask(&crew, &ChunkRanges::empty());
    let asked: BTreeSet<Fingerprint> = fetch.open.values().map(|open| open.peer).collect();
    assert_eq!(asked, (2..=5).map(peer).collect());
}

/// Data that verified is never written over, and nothing is written once the file was taken
/// to be finished.
#[test]
fn the_part_file_keeps_what_verified_first() {
    let fs = MemFs::new();
    let root = Path::new("/folder");
    fs.user_create_dir(root, ".syncroh").unwrap();
    let folder = fs.open_folder(root, FolderSettings::default()).unwrap();
    let mut temp = folder.create_temp().unwrap();
    let name = format!(".syncroh/tmp/{}", temp.name());
    let len = usize::try_from(3 * GROUP).unwrap();
    let group = usize::try_from(GROUP).unwrap();
    temp.write_at(GROUP, &vec![b'f'; group]).unwrap();
    let part = PartFile::new(temp, groups(1, 2));

    assert!(
        part.write_verified(0, &vec![b's'; len], &groups(0, 3))
            .unwrap()
    );
    let mut expected = vec![b's'; len];
    expected[group..2 * group].fill(b'f');
    assert_eq!(fs.user_read(root, &name), Some(expected.clone()));

    // A later copy of the same groups changes nothing.
    assert!(
        part.write_verified(0, &vec![b'l'; len], &groups(0, 3))
            .unwrap()
    );
    assert_eq!(fs.user_read(root, &name), Some(expected.clone()));

    let taken = part.take().unwrap();
    assert!(part.take().is_none());
    let tail = vec![b'x'; group];
    assert!(
        !part
            .write_verified(3 * GROUP, &tail, &groups(3, 4))
            .unwrap()
    );
    assert_eq!(fs.user_read(root, &name), Some(expected));
    drop(taken);
}
