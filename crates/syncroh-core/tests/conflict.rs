// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::BTreeSet;

use syncroh_core::conflict::{
    DEFAULT_MTIME_TOLERANCE_NS, Resolution, Side, conflict_copy_name, resolve,
};
use syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
use syncroh_core::index::{
    BatchError, CounterOverflow, DeviceShort, FileRecord, Kind, SignedBatch, VersionVector,
};
use syncroh_core::paths::NfcPath;

const A: DeviceShort = DeviceShort(1);
const B: DeviceShort = DeviceShort(2);
const BASE: DeviceShort = DeviceShort(9);
const SECOND: i64 = 1_000_000_000;
const TOLERANCE: i64 = DEFAULT_MTIME_TOLERANCE_NS;

type Counters<'a> = &'a [(DeviceShort, u64)];

fn vector(counters: Counters) -> VersionVector {
    let mut vector = VersionVector::new();
    for &(device, counter) in counters {
        for _ in 0..counter {
            vector.bump(device, 0).unwrap();
        }
    }
    vector
}

fn file(path: &str, content: u8, by: DeviceShort, mtime_ns: i64) -> FileRecord {
    FileRecord {
        path: NfcPath::parse(path).unwrap(),
        kind: Kind::File,
        deleted: false,
        size: 1,
        mtime_ns,
        exec: false,
        symlink_target: None,
        content: Some([content; 32]),
        version: VersionVector::new(),
        content_version: VersionVector::new(),
        mode_version: VersionVector::new(),
        modified_by: by,
        sequence: 1,
    }
}

fn versioned(
    mut record: FileRecord,
    version: Counters,
    content: Counters,
    mode: Counters,
) -> FileRecord {
    record.version = vector(version);
    record.content_version = vector(content);
    record.mode_version = vector(mode);
    record
}

fn deleted(mut record: FileRecord) -> FileRecord {
    record.deleted = true;
    record.content = None;
    record.size = 0;
    record
}

fn merged(resolution: Resolution) -> FileRecord {
    match resolution {
        Resolution::Merged(record) => record,
        other => panic!("expected a merge, got {other:?}"),
    }
}

#[test]
fn identical_content_never_conflicts() {
    let local = versioned(
        file("a.txt", 7, A, 100 * SECOND),
        &[(A, 2)],
        &[(A, 2)],
        &[(A, 1)],
    );
    let remote = versioned(
        file("a.txt", 7, B, 900 * SECOND),
        &[(A, 1), (B, 1)],
        &[(A, 1), (B, 1)],
        &[(A, 1)],
    );

    let on_local = merged(resolve(&local, &remote, TOLERANCE));
    let on_remote = merged(resolve(&remote, &local, TOLERANCE));
    assert_eq!(on_local, on_remote);
    assert_eq!(on_local.content, Some([7; 32]));
    assert_eq!(on_local.version, vector(&[(A, 2), (B, 1)]));
    assert_eq!(on_local.mtime_ns, 900 * SECOND);

    assert!(
        merged(resolve(
            &deleted(local.clone()),
            &deleted(remote.clone()),
            0
        ))
        .deleted
    );

    let mut dir_tombstone = deleted(remote.clone());
    dir_tombstone.kind = Kind::Dir;
    let both = merged(resolve(&deleted(local.clone()), &dir_tombstone, TOLERANCE));
    assert!(both.deleted);

    assert_eq!(resolve(&local, &local.clone(), 0), Resolution::InSync);
}

#[test]
fn content_beats_concurrent_metadata_change() {
    // Base: {A:1} with content 1. A edits the content; B only sets the exec bit and has a newer
    // mtime, which must not make the old content win.
    let local = versioned(
        file("run.sh", 2, A, 200 * SECOND),
        &[(A, 2)],
        &[(A, 2)],
        &[(A, 1)],
    );
    let mut remote = versioned(
        file("run.sh", 1, B, 500 * SECOND),
        &[(A, 1), (B, 1)],
        &[(A, 1)],
        &[(A, 1), (B, 1)],
    );
    remote.exec = true;

    for record in [
        merged(resolve(&local, &remote, TOLERANCE)),
        merged(resolve(&remote, &local, TOLERANCE)),
    ] {
        assert_eq!(record.content, Some([2; 32]));
        assert_eq!(record.mtime_ns, 200 * SECOND);
        assert!(record.exec);
        assert_eq!(record.version, vector(&[(A, 2), (B, 1)]));
        assert_eq!(record.content_version, vector(&[(A, 2)]));
        assert_eq!(record.mode_version, vector(&[(A, 1), (B, 1)]));
    }
}

#[test]
fn edit_beats_delete() {
    let local = deleted(versioned(
        file("notes.md", 1, A, 900 * SECOND),
        &[(A, 2)],
        &[(A, 2)],
        &[(A, 1)],
    ));
    let edited = versioned(
        file("notes.md", 3, B, 100 * SECOND),
        &[(A, 1), (B, 1)],
        &[(A, 1), (B, 1)],
        &[(A, 1)],
    );

    for record in [
        merged(resolve(&local, &edited, TOLERANCE)),
        merged(resolve(&edited, &local, TOLERANCE)),
    ] {
        assert!(!record.deleted);
        assert_eq!(record.content, Some([3; 32]));
        assert_eq!(record.version, vector(&[(A, 2), (B, 1)]));
    }

    // A delete is a content change, so it beats a concurrent mode-only change (decision 53).
    let mut chmodded = versioned(
        file("notes.md", 1, B, 100 * SECOND),
        &[(A, 1), (B, 1)],
        &[(A, 1)],
        &[(A, 1), (B, 1)],
    );
    chmodded.exec = true;
    assert!(merged(resolve(&local, &chmodded, TOLERANCE)).deleted);

    let later_delete = versioned(
        local.clone(),
        &[(A, 2), (B, 1)],
        &[(A, 2), (B, 1)],
        &[(A, 1)],
    );
    assert_eq!(resolve(&later_delete, &edited, 0), Resolution::KeepLocal);
}

#[test]
fn conflict_name_uses_fingerprint_and_hash() {
    let loser_device = DeviceShort(0x0123_4567_89ab_cdef);
    let path = "docs/report.final.txt";
    let local = versioned(
        file(path, 5, A, 1_796_481_100 * SECOND),
        &[(A, 2)],
        &[(A, 2)],
        &[(A, 1)],
    );
    let mut remote = versioned(
        file(path, 0, loser_device, 1_796_481_007 * SECOND + 500),
        &[(A, 1), (loser_device, 1)],
        &[(A, 1), (loser_device, 1)],
        &[(A, 1)],
    );
    let mut hash = [0u8; 32];
    hash[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    remote.content = Some(hash);
    let expected = "docs/report.final.syncroh-conflict-20261205-143007-01234567-deadbeef.txt";

    match resolve(&local, &remote, TOLERANCE) {
        Resolution::Conflict {
            winner,
            loser,
            copy_name,
        } => {
            assert_eq!(loser, Side::Remote);
            assert_eq!(winner.content, Some([5; 32]));
            assert_eq!(copy_name.as_str(), expected);
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    match resolve(&remote, &local, TOLERANCE) {
        Resolution::Conflict {
            loser, copy_name, ..
        } => {
            assert_eq!(loser, Side::Local);
            assert_eq!(copy_name.as_str(), expected);
        }
        other => panic!("expected a conflict, got {other:?}"),
    }

    let dotfile = file(".bashrc", 0xab, B, -SECOND);
    assert_eq!(
        conflict_copy_name(&dotfile).as_str(),
        ".bashrc.syncroh-conflict-19691231-235959-00000000-abababab"
    );

    let mut unhashed = dotfile.clone();
    unhashed.content = None;
    assert!(
        !conflict_copy_name(&unhashed)
            .as_str()
            .ends_with("-00000000")
    );

    let close = versioned(
        file(path, 9, B, 1_796_481_101 * SECOND),
        &[(B, 1)],
        &[(B, 1)],
        &[],
    );
    match resolve(&local, &close, TOLERANCE) {
        Resolution::Conflict { loser, .. } => assert_eq!(loser, Side::Local),
        other => panic!("expected a conflict, got {other:?}"),
    }
}

/// Steps one device's record through `incoming` and checks the mirrored call agrees.
fn step(state: &FileRecord, incoming: &FileRecord, copies: &mut BTreeSet<String>) -> FileRecord {
    let forward = apply(state, incoming, resolve(state, incoming, TOLERANCE), copies);
    let backward = apply(incoming, state, resolve(incoming, state, TOLERANCE), copies);
    assert_eq!(forward, backward, "resolve depends on argument order");
    forward
}

fn apply(
    local: &FileRecord,
    remote: &FileRecord,
    resolution: Resolution,
    copies: &mut BTreeSet<String>,
) -> FileRecord {
    let mut next = match resolution {
        Resolution::InSync | Resolution::KeepLocal => local.clone(),
        Resolution::TakeRemote => remote.clone(),
        Resolution::Merged(record) => record,
        Resolution::Conflict {
            winner, copy_name, ..
        } => {
            copies.insert(copy_name.as_str().to_owned());
            winner
        }
    };
    next.sequence = 0;
    next
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for shorter in permutations(n - 1) {
        for position in 0..=shorter.len() {
            let mut order = shorter.clone();
            order.insert(position, n - 1);
            all.push(order);
        }
    }
    all
}

fn assert_converges(records: &[FileRecord]) -> (FileRecord, BTreeSet<String>) {
    let mut outcomes = Vec::new();
    for order in permutations(records.len()) {
        let mut copies = BTreeSet::new();
        let mut state = records[order[0]].clone();
        state.sequence = 0;
        for &index in &order[1..] {
            state = step(&state, &records[index], &mut copies);
        }
        for record in records {
            assert!(matches!(
                resolve(&state, record, TOLERANCE),
                Resolution::InSync | Resolution::KeepLocal
            ));
        }
        outcomes.push((order, state, copies));
    }
    let (_, first_state, first_copies) = &outcomes[0];
    for (order, state, copies) in &outcomes {
        assert_eq!(state, first_state, "order {order:?} diverged");
        assert_eq!(copies, first_copies, "order {order:?} made other copies");
    }
    (first_state.clone(), first_copies.clone())
}

#[test]
fn concurrent_records_converge_in_any_order() {
    let (d1, d2, d3, d4) = (
        DeviceShort(1),
        DeviceShort(2),
        DeviceShort(3),
        DeviceShort(4),
    );
    let base = |device| [(BASE, 1), (device, 1)];

    // Metadata only, mtimes within tolerance of their neighbours but not of each other.
    let a = versioned(file("m", 1, d3, 0), &base(d3), &[(BASE, 1)], &[(BASE, 1)]);
    let b = versioned(
        file("m", 1, d2, 1_500_000_000),
        &base(d2),
        &[(BASE, 1)],
        &[(BASE, 1)],
    );
    let mut c = versioned(
        file("m", 1, d1, 3 * SECOND),
        &base(d1),
        &[(BASE, 1)],
        &base(d1),
    );
    c.exec = true;
    let (record, copies) = assert_converges(&[a, b, c]);
    assert_eq!((record.mtime_ns, record.exec), (3 * SECOND, true));
    assert!(copies.is_empty());

    // Two edits, a delete and a chmod.
    let e1 = versioned(
        file("f", 2, d1, 10 * SECOND),
        &base(d1),
        &base(d1),
        &[(BASE, 1)],
    );
    let e2 = versioned(
        file("f", 3, d2, 10_500_000_000),
        &base(d2),
        &base(d2),
        &[(BASE, 1)],
    );
    let gone = deleted(versioned(
        file("f", 1, d3, 11 * SECOND),
        &base(d3),
        &base(d3),
        &[(BASE, 1)],
    ));
    let mut chmod = versioned(
        file("f", 1, d4, 5 * SECOND),
        &base(d4),
        &[(BASE, 1)],
        &base(d4),
    );
    chmod.exec = true;
    let (record, copies) = assert_converges(&[e1.clone(), e2, gone, chmod]);
    assert_eq!((record.content, record.exec), (Some([3; 32]), true));
    assert_eq!(
        copies,
        BTreeSet::from([conflict_copy_name(&e1).as_str().to_owned()])
    );

    // A chmod -x is kept against a concurrent edit, and tombstones of different kinds merge.
    let base_exec = |record: FileRecord| FileRecord {
        exec: true,
        ..record
    };
    let mut clear = versioned(file("g", 1, d1, 0), &base(d1), &[(BASE, 1)], &base(d1));
    clear.exec = false;
    let edit = base_exec(versioned(
        file("g", 2, d2, 0),
        &base(d2),
        &base(d2),
        &[(BASE, 1)],
    ));
    let file_gone = deleted(versioned(
        file("g", 1, d3, 0),
        &base(d3),
        &base(d3),
        &[(BASE, 1)],
    ));
    let mut dir_gone = deleted(versioned(
        file("g", 1, d4, 0),
        &base(d4),
        &base(d4),
        &[(BASE, 1)],
    ));
    dir_gone.kind = Kind::Dir;
    let (record, copies) = assert_converges(&[clear, edit, file_gone, dir_gone]);
    assert_eq!(
        (record.content, record.exec, record.deleted),
        (Some([2; 32]), false, false)
    );
    assert!(copies.is_empty());

    // A new directory beats a new file, which is kept as a copy.
    let mut dir = versioned(file("h", 0, d1, 0), &base(d1), &base(d1), &[(BASE, 1)]);
    dir.kind = Kind::Dir;
    dir.content = None;
    let new_file = versioned(
        file("h", 4, d2, 99 * SECOND),
        &base(d2),
        &base(d2),
        &[(BASE, 1)],
    );
    let (record, copies) = assert_converges(&[dir, new_file.clone()]);
    assert_eq!(record.kind, Kind::Dir);
    assert_eq!(
        copies,
        BTreeSet::from([conflict_copy_name(&new_file).as_str().to_owned()])
    );
}

#[test]
fn counters_refuse_overflow() {
    let mut full = VersionVector::new();
    full.bump(A, u64::MAX).unwrap();
    assert_eq!(full.bump(A, 0), Err(CounterOverflow(A)));
    assert_eq!(full.get(A), u64::MAX);
}

#[test]
fn batch_signature_binds_author_and_records() {
    let root = Fingerprint::from_bytes([1; 48]);
    let other_root = Fingerprint::from_bytes([2; 48]);
    let key = SigningKey::from_seed(&Seed::from_bytes(&[7; 32]), "device").unwrap();
    let other = SigningKey::from_seed(&Seed::from_bytes(&[8; 32]), "device").unwrap();
    let author = DeviceShort::of(&key.public().fingerprint());
    let records: Vec<FileRecord> = (0..2u8)
        .map(|index| {
            let mut record = file(&format!("f{index}"), index, author, 10);
            record.sequence = 5 + u64::from(index);
            record
        })
        .collect();
    let batch = SignedBatch::sign(&key, &root, "photos".into(), 3, 5, records.clone()).unwrap();
    batch.verify(&root).unwrap();
    assert!(matches!(
        batch.verify(&other_root),
        Err(BatchError::Crypto(_))
    ));

    let wire = postcard::to_allocvec(&batch).unwrap();
    let decoded: SignedBatch = postcard::from_bytes(&wire).unwrap();
    assert_eq!(decoded, batch);
    decoded.verify(&root).unwrap();

    let mut edited = batch.clone();
    edited.records[1].content = Some([0xff; 32]);
    assert!(matches!(edited.verify(&root), Err(BatchError::Crypto(_))));

    let mut moved = batch.clone();
    moved.folder = "documents".into();
    assert!(matches!(moved.verify(&root), Err(BatchError::Crypto(_))));

    let mut new_epoch = batch.clone();
    new_epoch.epoch = 4;
    assert!(matches!(
        new_epoch.verify(&root),
        Err(BatchError::Crypto(_))
    ));

    let mut swapped_key = batch.clone();
    swapped_key.author_key = other.public();
    assert!(matches!(
        swapped_key.verify(&root),
        Err(BatchError::AuthorMismatch)
    ));

    let mut claimed = batch.clone();
    claimed.author = other.public().fingerprint();
    claimed.author_key = other.public();
    assert!(claimed.verify(&root).is_err());

    // A resolution carries its content author's name; the signature names the publisher.
    let mut resolution = records.clone();
    resolution[0].modified_by = B;
    let relayed = SignedBatch::sign(&key, &root, "photos".into(), 3, 5, resolution).unwrap();
    assert!(relayed.verify(&root).is_ok());
    assert!(matches!(
        SignedBatch::sign(&key, &root, "photos".into(), 3, 4, records.clone()),
        Err(BatchError::SequenceGap { index: 0, .. })
    ));

    let mut at_end = records;
    at_end[0].sequence = u64::MAX;
    at_end[1].sequence = u64::MAX;
    assert!(matches!(
        SignedBatch::sign(&key, &root, "photos".into(), 3, u64::MAX, at_end),
        Err(BatchError::SequenceOverflow { index: 1 })
    ));
}
