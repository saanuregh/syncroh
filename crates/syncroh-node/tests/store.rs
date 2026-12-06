// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The plan's crash test is in `store_crash.rs`.

mod store_support;

use std::time::Duration;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use store_support::*;
use syncroh_core::crypto::{AlgorithmId, Signature, SignatureList, sha384};
use syncroh_core::index::SignedBatch;
use syncroh_core::log::{Entry, EntryBody, LogHash};
use syncroh_core::planner::PlannerState;
use syncroh_core::spec::ClusterSpec;
use syncroh_node::store::{BatchOutcome, Migration, Store, StoreError};

/// Added by the test-only migration to version 2.
const FOLDER_STATE_V2: TableDefinition<&str, &[u8]> = TableDefinition::new("folder_state_v2");

/// Stands in for the scanner's cache value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    size: u64,
    mtime_ns: i64,
    content: [u8; 32],
}

fn known(size: u64) -> Known {
    Known {
        size,
        mtime_ns: -1,
        content: [size as u8; 32],
    }
}

fn log_entries() -> Vec<Entry> {
    let root = key(50);
    let mut genesis = Entry::new(
        LogHash::ZERO,
        EntryBody::Genesis {
            root: root.public(),
            cluster_name: "home".to_owned(),
        },
    );
    genesis.sign(&root).unwrap();
    let mut cert = Entry::new(
        genesis.hash().unwrap(),
        EntryBody::AdminCert {
            device: fp(&key(1)),
            key: key(1).public(),
        },
    );
    cert.sign(&root).unwrap();
    vec![genesis, cert]
}

/// Test-only step to version 2: copies each folder's scalar row into a new table with a new
/// value format, keeping the version 1 rows.
fn up_to_2(txn: &redb::WriteTransaction) -> Result<(), StoreError> {
    let old = txn.open_table(FOLDER_STATE)?;
    let mut new = txn.open_table(FOLDER_STATE_V2)?;
    for row in old.range(..)? {
        let (folder, value) = row?;
        let mut converted = value.value().to_vec();
        converted[0] = 2;
        new.insert(folder.value(), converted.as_slice())?;
    }
    Ok(())
}

fn down_to_1(txn: &redb::WriteTransaction) -> Result<(), StoreError> {
    txn.delete_table(FOLDER_STATE_V2)?;
    Ok(())
}

const TO_2: Migration = Migration {
    up: up_to_2,
    down: down_to_1,
};

fn failing_up(_: &redb::WriteTransaction) -> Result<(), StoreError> {
    Err(StoreError::Corrupt("test migration fails"))
}

#[test]
fn store_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let (a, b) = (key(1), key(2));
    let state = sample_state();

    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 1);
    assert_eq!(store.load_folder_state("photos").unwrap(), None);
    store.save_folder_state("photos", &state).unwrap();
    assert_eq!(
        store.load_folder_state("photos").unwrap(),
        Some(state.clone())
    );

    // A later save drops, changes and adds rows; another folder stays separate.
    let mut later = state.clone();
    later.entries.remove(0);
    later.entries[0] = entry("dir/b.txt", 8);
    later.entries.push(entry("zz", 9));
    later.pending.truncate(1);
    later.issued.clear();
    later.progress.pop();
    later.next_seq = 10;
    later.resyncing = false;
    let ab_1_2 = batch(&a, "photos", 10, 1, 2);
    let ab_3_5 = batch(&a, "photos", 10, 3, 3);
    let ab_6 = batch(&a, "photos", 10, 6, 1);
    let ab_next_epoch = batch(&a, "photos", 11, 1, 1);
    let b_batch = batch(&b, "photos", 10, 1, 1);
    let other_folder = batch(&a, "docs", 10, 1, 1);
    // This device's own batches go in with the state that issued them.
    store
        .save_folder_state_with_batches("photos", &later, &[ab_3_5.clone(), ab_1_2.clone()])
        .unwrap();
    store.save_folder_state("photosx", &state).unwrap();
    for one in [&ab_6, &ab_next_epoch, &b_batch, &other_folder] {
        assert_eq!(store.put_batch(one).unwrap(), BatchOutcome::New);
    }

    // Records decide, not signatures: a re-signed copy is the same batch, while other records
    // at a stored sequence, at the same start or overlapping, are a conflict and not stored.
    assert_eq!(
        store.put_batch(&batch(&a, "photos", 10, 3, 3)).unwrap(),
        BatchOutcome::Same
    );
    let mut forged = ab_3_5.clone();
    forged.records[1].size += 1;
    assert_eq!(store.put_batch(&forged).unwrap(), BatchOutcome::Conflict);
    for (first_seq, len) in [(2, 2), (5, 3), (4, 1), (0, 2)] {
        let overlapping = batch(&a, "photos", 10, first_seq, len);
        assert_eq!(
            store.put_batch(&overlapping).unwrap(),
            BatchOutcome::Conflict,
            "{first_seq}+{len}"
        );
    }
    // A conflict fails the write-ahead save, which then stores nothing.
    let mut newer = later.clone();
    newer.next_seq = 11;
    assert!(matches!(
        store.save_folder_state_with_batches("photos", &newer, &[forged]),
        Err(StoreError::BatchConflict {
            epoch: 10,
            first_seq: 3,
            ..
        })
    ));
    assert_eq!(
        store.load_folder_state("photos").unwrap(),
        Some(later.clone())
    );

    store
        .save_known("photos", &[(nfc("a.txt"), known(1)), (nfc("b"), known(2))])
        .unwrap();
    store
        .save_known("photos", &[(nfc("b"), known(3)), (nfc("c"), known(4))])
        .unwrap();
    store
        .save_known("photosx", &[(nfc("a.txt"), known(9))])
        .unwrap();
    store
        .remove_known("photos", &[nfc("a.txt"), nfc("missing")])
        .unwrap();

    // Log entries are stored parents first only.
    let entries = log_entries();
    assert!(matches!(
        store.put_log_entry(&entries[1]),
        Err(StoreError::LogParentMissing(_))
    ));
    let mut orphan_genesis = entries[0].clone();
    orphan_genesis.parent = entries[1].parent;
    assert!(matches!(
        store.put_log_entry(&orphan_genesis),
        Err(StoreError::LogGenesisNotFirst)
    ));
    for one in &entries {
        assert!(store.put_log_entry(one).unwrap());
    }
    assert!(!store.put_log_entry(&entries[0]).unwrap());
    let second_genesis = Entry::new(
        LogHash::ZERO,
        EntryBody::Genesis {
            root: key(51).public(),
            cluster_name: "other".to_owned(),
        },
    );
    assert!(matches!(
        store.put_log_entry(&second_genesis),
        Err(StoreError::LogGenesisNotFirst)
    ));
    let missing = LogHash::from_bytes([9; 48]);
    let merge = Entry::new(
        entries[1].hash().unwrap(),
        EntryBody::Merge {
            other_parent: missing,
            spec: ClusterSpec::empty(),
        },
    );
    assert!(matches!(
        store.put_log_entry(&merge),
        Err(StoreError::LogParentMissing(parent)) if parent == missing
    ));

    let id = store.store_id();
    drop(store);

    let store = Store::open(&path).unwrap();
    assert_eq!(store.store_id(), id);
    assert_eq!(store.load_folder_state("photos").unwrap(), Some(later));
    assert_eq!(
        store.load_folder_state("photosx").unwrap(),
        Some(state.clone())
    );

    let all = vec![ab_1_2.clone(), ab_3_5.clone(), ab_6.clone()];
    let (fa, fb) = (fp(&a), fp(&b));
    let from = |author, epoch, seq, limit| {
        store
            .batches_from("photos", author, epoch, seq, limit)
            .unwrap()
    };
    assert_eq!(from(&fa, 10, 1, ALL), all);
    assert_eq!(from(&fa, 10, 0, ALL), all);
    assert_eq!(from(&fa, 10, 4, ALL), vec![ab_3_5.clone(), ab_6.clone()]);
    assert_eq!(from(&fa, 10, 6, ALL), vec![ab_6.clone()]);
    assert_eq!(from(&fa, 10, 7, ALL), vec![]);
    assert_eq!(from(&fa, 11, 1, ALL), vec![ab_next_epoch]);
    assert_eq!(from(&fb, 10, 1, ALL), vec![b_batch]);
    assert_eq!(
        store.batches_from("docs", &fp(&a), 10, 1, ALL).unwrap(),
        vec![other_folder]
    );
    // Paging: the next page starts after the last batch returned.
    assert_eq!(from(&fa, 10, 1, 1), vec![ab_1_2.clone()]);
    assert_eq!(from(&fa, 10, 3, 2), vec![ab_3_5.clone(), ab_6.clone()]);
    assert_eq!(from(&fa, 10, 1, 0), vec![]);

    let mut photos_epochs = vec![(fp(&a), 10), (fp(&a), 11), (fp(&b), 10)];
    photos_epochs.sort();
    assert_eq!(store.batch_epochs("photos").unwrap(), photos_epochs);
    assert_eq!(store.batch_epochs("docs").unwrap(), vec![(fp(&a), 10)]);
    assert_eq!(store.batch_epochs("photosx").unwrap(), vec![]);

    // The hash cache survives a clean close although its writes are not durable.
    let photos_known = store.load_known::<Known>("photos").unwrap();
    assert_eq!(
        photos_known.into_iter().collect::<Vec<_>>(),
        vec![(nfc("b"), known(3)), (nfc("c"), known(4))]
    );
    assert_eq!(
        store
            .load_known::<Known>("photosx")
            .unwrap()
            .into_values()
            .collect::<Vec<_>>(),
        vec![known(9)]
    );
    assert!(store.load_known::<Known>("docs").unwrap().is_empty());

    assert_eq!(store.log_entries().unwrap(), entries);

    // Removing a folder removes its state, cache and batches, and nothing of other folders.
    store.remove_folder("photosx").unwrap();
    store.remove_folder("docs").unwrap();
    assert_eq!(store.load_folder_state("photosx").unwrap(), None);
    assert!(store.load_known::<Known>("photosx").unwrap().is_empty());
    assert_eq!(store.batch_epochs("docs").unwrap(), vec![]);
    assert!(store.load_folder_state("photos").unwrap().is_some());
    assert_eq!(store.load_known::<Known>("photos").unwrap().len(), 2);
    assert_eq!(from(&fa, 10, 1, ALL), all);

    // Epochs are unix milliseconds or above and never repeat, also across a lost file.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let epoch = store.epoch().unwrap();
    assert!(epoch >= now_ms - 60_000, "a new store starts at unix ms");
    let first = store.bump_epoch().unwrap();
    let second = store.bump_epoch().unwrap();
    assert!(first > epoch && second > first && first >= now_ms);
    drop(store);
    assert_eq!(Store::open(&path).unwrap().epoch().unwrap(), second);
    // The reported case: the file is lost right after two bumps. Two bumps run at most 2 ms
    // ahead of the clock, so 3 ms later the recreated file starts past them.
    std::fs::remove_file(&path).unwrap();
    std::thread::sleep(Duration::from_millis(3));
    let store = Store::open(&path).unwrap();
    assert!(store.epoch().unwrap() > second);
    // Bumps that ran further ahead are passed with the highest old epoch peers report.
    let past = store.bump_epoch_past(second + 1_000_000).unwrap();
    assert_eq!(past, second + 1_000_001);
    drop(store);
    assert_eq!(Store::open(&path).unwrap().epoch().unwrap(), past);
}

#[test]
fn format_version_checked_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    store.save_folder_state("photos", &sample_state()).unwrap();
    drop(store);

    // Newer than this build: refused, not a byte written, not even a missing table.
    raw_delete_table(&path, FOLDER_KNOWN);
    raw_set_format_version(&path, 7);
    let state_row = raw_get(&path, FOLDER_STATE, "photos");
    let names = table_names(&path);
    let file = std::fs::read(&path).unwrap();
    match Store::open(&path) {
        Err(StoreError::NewerFormat {
            found: 7,
            supported: 1,
        }) => {}
        other => panic!("expected NewerFormat, got {:?}", other.err()),
    }
    match Store::open_with(&path, &[TO_2]) {
        Err(StoreError::NewerFormat {
            found: 7,
            supported: 2,
        }) => {}
        other => panic!("expected NewerFormat, got {:?}", other.err()),
    }
    let message = Store::open(&path).err().unwrap().to_string();
    assert!(message.contains("format version 7") && message.contains("untouched"));
    assert!(matches!(
        Store::roll_back(&path, &[TO_2], 1),
        Err(StoreError::NewerFormat { found: 7, .. })
    ));
    assert!(std::fs::read(&path).unwrap() == file, "the file changed");
    assert_eq!(
        raw_get(&path, META, "format_version"),
        Some(7u32.to_be_bytes().to_vec())
    );
    assert_eq!(raw_get(&path, FOLDER_STATE, "photos"), state_row);
    assert_eq!(table_names(&path), names);
    raw_set_format_version(&path, 1);

    // A version 1 file without a newer table gets it on open, with no migration.
    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 1);
    assert!(store.load_known::<Known>("photos").unwrap().is_empty());
    store.save_known("photos", &[(nfc("a"), known(1))]).unwrap();
    assert_eq!(store.load_known::<Known>("photos").unwrap().len(), 1);
    drop(store);
    let names = table_names(&path);
    assert!(names.contains(&"folder_known".to_owned()));

    // A failing step leaves version 1 and its data in place.
    let failing = Migration {
        up: failing_up,
        down: down_to_1,
    };
    assert!(matches!(
        Store::open_with(&path, &[failing]),
        Err(StoreError::Migration { from: 1, to: 2, .. })
    ));
    assert_eq!(table_names(&path), names);
    assert_eq!(Store::open(&path).unwrap().format_version(), 1);

    // Older than this build: migrated up.
    let store = Store::open_with(&path, &[TO_2]).unwrap();
    assert_eq!(store.format_version(), 2);
    assert_eq!(
        store.load_folder_state("photos").unwrap(),
        Some(sample_state())
    );
    drop(store);
    assert_eq!(
        raw_get(&path, META, "format_version"),
        Some(2u32.to_be_bytes().to_vec())
    );
    assert!(raw_get(&path, FOLDER_STATE_V2, "photos").is_some());

    // A new file is created at the newest version directly.
    let fresh = dir.path().join("fresh.redb");
    assert_eq!(
        Store::open_with(&fresh, &[TO_2]).unwrap().format_version(),
        2
    );
}

#[test]
fn migration_up_down_keeps_old_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let state = PlannerState {
        epoch: store.epoch().unwrap(),
        ..sample_state()
    };
    store.save_folder_state("photos", &state).unwrap();
    assert!(!store.folder_state_is_stale("photos").unwrap());
    assert!(!store.folder_state_is_stale("never saved").unwrap());
    let a = key(1);
    let batch = batch(&a, "photos", 10, 1, 2);
    store.put_batch(&batch).unwrap();
    let entries = log_entries();
    for one in &entries {
        store.put_log_entry(one).unwrap();
    }
    let (epoch, id) = (store.epoch().unwrap(), store.store_id());
    drop(store);
    let names_v1 = table_names(&path);
    let row_v1 = raw_get(&path, FOLDER_STATE, "photos").unwrap();

    let check_v1_data = |store: &Store| {
        assert_eq!(
            store.load_folder_state("photos").unwrap(),
            Some(state.clone())
        );
        assert_eq!(
            store.batches_from("photos", &fp(&a), 10, 1, ALL).unwrap(),
            vec![batch.clone()]
        );
        assert_eq!(store.log_entries().unwrap(), entries);
        assert_eq!(store.store_id(), id);
    };

    // Up, twice: the second open has nothing to do.
    for _ in 0..2 {
        let store = Store::open_with(&path, &[TO_2]).unwrap();
        assert_eq!(store.format_version(), 2);
        check_v1_data(&store);
        assert_eq!(store.epoch().unwrap(), epoch);
    }
    let mut converted = row_v1.clone();
    converted[0] = 2;
    assert_eq!(raw_get(&path, FOLDER_STATE_V2, "photos"), Some(converted));
    assert_eq!(raw_get(&path, FOLDER_STATE, "photos"), Some(row_v1.clone()));

    // The version 1 build refuses the newer file until it is rolled back.
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::NewerFormat { found: 2, .. })
    ));

    // Down, twice: the second roll-back has nothing to do. The first bumps the epoch, so the
    // driver sees the folder state as stale and resets rather than restoring it.
    Store::roll_back(&path, &[TO_2], 1).unwrap();
    let rolled_back = raw_get(&path, META, "epoch");
    let file = std::fs::read(&path).unwrap();
    Store::roll_back(&path, &[TO_2], 1).unwrap();
    assert!(
        std::fs::read(&path).unwrap() == file,
        "a no-op roll-back wrote"
    );
    assert_eq!(table_names(&path), names_v1);
    assert_eq!(raw_get(&path, FOLDER_STATE, "photos"), Some(row_v1.clone()));
    assert_eq!(raw_get(&path, META, "epoch"), rolled_back);
    assert_eq!(
        raw_get(&path, META, "format_version"),
        Some(1u32.to_be_bytes().to_vec())
    );
    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 1);
    check_v1_data(&store);
    assert!(store.epoch().unwrap() > epoch);
    assert!(store.folder_state_is_stale("photos").unwrap());
    drop(store);

    // Each step on its own gives the same result when run twice.
    let db = Database::open(&path).unwrap();
    let txn = db.begin_write().unwrap();
    up_to_2(&txn).unwrap();
    up_to_2(&txn).unwrap();
    down_to_1(&txn).unwrap();
    down_to_1(&txn).unwrap();
    txn.commit().unwrap();
    drop(db);
    assert_eq!(table_names(&path), names_v1);
}

/// Pins the stored bytes of version 1, so a changed stored type (from syncroh-core too) fails
/// here unless it comes with a migration and a new format byte. Long rows are pinned by their
/// SHA-384; signatures are fixed bytes, since ML-DSA signing is randomized.
#[test]
fn stored_bytes_are_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let a = key(1);
    let signature = Signature::from_bytes(AlgorithmId::MlDsa87, vec![0x5a; 4627]);
    let batch = SignedBatch {
        author: fp(&a),
        author_key: a.public(),
        folder: "photos".to_owned(),
        epoch: 10,
        first_seq: 1,
        records: records(1, 2),
        signature: signature.clone(),
    };
    let root = key(50);
    let mut signatures = SignatureList::new();
    signatures.push(fp(&root), signature);
    let genesis = Entry {
        signatures,
        ..Entry::new(
            LogHash::ZERO,
            EntryBody::Genesis {
                root: root.public(),
                cluster_name: "home".to_owned(),
            },
        )
    };
    let store = Store::open(&path).unwrap();
    store.save_folder_state("photos", &sample_state()).unwrap();
    assert_eq!(store.put_batch(&batch).unwrap(), BatchOutcome::New);
    assert!(store.put_log_entry(&genesis).unwrap());
    drop(store);

    let db = Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    let state_row = txn
        .open_table(FOLDER_STATE)
        .unwrap()
        .get("photos")
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let entry_row = txn
        .open_table(FOLDER_ENTRIES)
        .unwrap()
        .get(("photos", "a.txt".as_bytes()))
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let refused_row = txn
        .open_table(FOLDER_REFUSED)
        .unwrap()
        .get(("photos", 0u64.to_be_bytes().as_slice()))
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let copy_wait_row = txn
        .open_table(FOLDER_COPY_WAITS)
        .unwrap()
        .get((
            "photos",
            "b.syncroh-conflict-20231114-221320-0a0b0c0d-01010101.txt".as_bytes(),
        ))
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let batch_row = txn
        .open_table(BATCHES)
        .unwrap()
        .get(("photos", fp(&a).as_bytes(), 10, 1))
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let log_row = txn
        .open_table(LOG_ENTRIES)
        .unwrap()
        .get(genesis.hash().unwrap().as_bytes())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();

    assert_eq!(
        hex(&state_row),
        "012a0601000130f997d440d5797c05334a264e3c34e37bd679bd5645890a608c84e8b87d489b65b101577af91dea41f5a8575a3f6135f801010180e2cfaa06001e64"
    );
    assert_eq!(
        hex(&refused_row),
        "0130f997d440d5797c05334a264e3c34e37bd679bd5645890a608c84e8b87d489b65b101577af91dea41f5a8575a3f6135f80a03086c6f636b65642f7801"
    );
    assert_eq!(
        hex(&entry_row),
        "0105612e7478740000018080d0e2c6bfce972f00000101010101010101010101010101010101010101010101010101010101010101010107010107010007010000"
    );
    assert_eq!(
        hex(&sha384(&[&copy_wait_row])),
        "570c1f7409b09fec13b08cd2ecfdf2c4c3508deb850d93bdf54b7fe2dd8c03ce72623bb0b47ef4b0179cbc7ddecaa325"
    );
    assert_eq!(
        hex(&sha384(&[&batch_row])),
        "fa20c6a8fa8a00cdcf85987cc0ebb13c9b3d03ec406a3b4f2b1d4411d26d9a63d6dc06153f2436b85f359a92767751b9"
    );
    assert_eq!(
        hex(&sha384(&[&log_row])),
        "d688c871426d5d7a393bbd21bdc34252d57170e10ef55423d2738f668230ed864114115b41a1ebfd74e7a1404bcb2c1f"
    );
}
