// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The store's file format: the version check, migrations, and the pinned stored bytes.

mod store_support;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use store_support::*;
use syncroh_core::crypto::{AlgorithmId, Signature, SignatureList, sha384};
use syncroh_core::index::SignedBatch;
use syncroh_core::log::{Entry, EntryBody, LogHash};
use syncroh_core::planner::PlannerState;
use syncroh_node::store::{BatchOutcome, MIGRATIONS, Migration, Store, StoreError};

/// Added by the test-only migration to version 3.
const FOLDER_STATE_V3: TableDefinition<&str, &[u8]> = TableDefinition::new("folder_state_v3");

/// Test-only step to version 3: copies each folder's scalar row into a new table with a new
/// value format, keeping the older rows.
fn up_to_3(txn: &redb::WriteTransaction) -> Result<(), StoreError> {
    let old = txn.open_table(FOLDER_STATE)?;
    let mut new = txn.open_table(FOLDER_STATE_V3)?;
    for row in old.range(..)? {
        let (folder, value) = row?;
        let mut converted = value.value().to_vec();
        converted[0] = 3;
        new.insert(folder.value(), converted.as_slice())?;
    }
    Ok(())
}

fn down_to_2(txn: &redb::WriteTransaction) -> Result<(), StoreError> {
    txn.delete_table(FOLDER_STATE_V3)?;
    Ok(())
}

/// The production migrations and the test-only step to version 3.
const WITH_3: [Migration; 2] = [
    MIGRATIONS[0],
    Migration {
        up: up_to_3,
        down: down_to_2,
    },
];

fn failing_up(_: &redb::WriteTransaction) -> Result<(), StoreError> {
    Err(StoreError::Corrupt("test migration fails"))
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
            supported: 2,
        }) => {}
        other => panic!("expected NewerFormat, got {:?}", other.err()),
    }
    match Store::open_with(&path, &WITH_3) {
        Err(StoreError::NewerFormat {
            found: 7,
            supported: 3,
        }) => {}
        other => panic!("expected NewerFormat, got {:?}", other.err()),
    }
    let message = Store::open(&path).err().unwrap().to_string();
    assert!(message.contains("format version 7") && message.contains("untouched"));
    assert!(matches!(
        Store::roll_back(&path, &WITH_3, 1),
        Err(StoreError::NewerFormat { found: 7, .. })
    ));
    assert!(std::fs::read(&path).unwrap() == file, "the file changed");
    assert_eq!(
        raw_get(&path, META, "format_version"),
        Some(7u32.to_be_bytes().to_vec())
    );
    assert_eq!(raw_get(&path, FOLDER_STATE, "photos"), state_row);
    assert_eq!(table_names(&path), names);
    raw_set_format_version(&path, 2);

    // A version 2 file without a newer table gets it on open, with no migration.
    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 2);
    assert!(store.load_known::<Known>("photos").unwrap().is_empty());
    store.save_known("photos", &[(nfc("a"), known(1))]).unwrap();
    assert_eq!(store.load_known::<Known>("photos").unwrap().len(), 1);
    drop(store);
    let names = table_names(&path);
    assert!(names.contains(&"folder_known".to_owned()));

    // A failing step leaves version 2 and its data in place.
    let failing = [
        MIGRATIONS[0],
        Migration {
            up: failing_up,
            down: down_to_2,
        },
    ];
    assert!(matches!(
        Store::open_with(&path, &failing),
        Err(StoreError::Migration { from: 2, to: 3, .. })
    ));
    assert_eq!(table_names(&path), names);
    assert_eq!(Store::open(&path).unwrap().format_version(), 2);

    // Older than this build: migrated up.
    let store = Store::open_with(&path, &WITH_3).unwrap();
    assert_eq!(store.format_version(), 3);
    assert_eq!(
        store.load_folder_state("photos").unwrap(),
        Some(sample_state())
    );
    drop(store);
    assert_eq!(
        raw_get(&path, META, "format_version"),
        Some(3u32.to_be_bytes().to_vec())
    );
    assert!(raw_get(&path, FOLDER_STATE_V3, "photos").is_some());

    // A new file is created at the newest version directly.
    let fresh = dir.path().join("fresh.redb");
    assert_eq!(
        Store::open_with(&fresh, &WITH_3).unwrap().format_version(),
        3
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
    let names_v2 = table_names(&path);
    let row_v2 = raw_get(&path, FOLDER_STATE, "photos").unwrap();

    let check_v2_data = |store: &Store| {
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
        let store = Store::open_with(&path, &WITH_3).unwrap();
        assert_eq!(store.format_version(), 3);
        check_v2_data(&store);
        assert_eq!(store.epoch().unwrap(), epoch);
    }
    let mut converted = row_v2.clone();
    converted[0] = 3;
    assert_eq!(raw_get(&path, FOLDER_STATE_V3, "photos"), Some(converted));
    assert_eq!(raw_get(&path, FOLDER_STATE, "photos"), Some(row_v2.clone()));

    // The version 2 build refuses the newer file until it is rolled back.
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::NewerFormat { found: 3, .. })
    ));

    // Down, twice: the second roll-back has nothing to do. The first bumps the epoch, so the
    // driver sees the folder state as stale and resets rather than restoring it.
    Store::roll_back(&path, &WITH_3, 2).unwrap();
    let rolled_back = raw_get(&path, META, "epoch");
    let file = std::fs::read(&path).unwrap();
    Store::roll_back(&path, &WITH_3, 2).unwrap();
    assert!(
        std::fs::read(&path).unwrap() == file,
        "a no-op roll-back wrote"
    );
    assert_eq!(table_names(&path), names_v2);
    assert_eq!(raw_get(&path, FOLDER_STATE, "photos"), Some(row_v2.clone()));
    assert_eq!(raw_get(&path, META, "epoch"), rolled_back);
    assert_eq!(
        raw_get(&path, META, "format_version"),
        Some(2u32.to_be_bytes().to_vec())
    );
    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 2);
    check_v2_data(&store);
    assert!(store.epoch().unwrap() > epoch);
    assert!(store.folder_state_is_stale("photos").unwrap());
    drop(store);

    // Each step on its own gives the same result when run twice.
    let db = Database::open(&path).unwrap();
    let txn = db.begin_write().unwrap();
    up_to_3(&txn).unwrap();
    up_to_3(&txn).unwrap();
    down_to_2(&txn).unwrap();
    down_to_2(&txn).unwrap();
    txn.commit().unwrap();
    drop(db);
    assert_eq!(table_names(&path), names_v2);
}

/// The tables store format 2 adds.
const FORMAT_2_TABLES: [&str; 11] = [
    "ackers",
    "acks",
    "batch_archive",
    "batch_bases",
    "folder_bases",
    "folder_own_records",
    "folder_sources",
    "folder_uncommitted",
    "log_archive",
    "out_of_sync",
    "proposals",
];

/// An M1 (format 1) store opened by this build gets the format 2 tables, empty, and keeps all
/// its data; rolling back removes exactly those tables.
#[test]
fn format_2_up_down_keeps_m1_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open_with(&path, &[]).unwrap();
    assert_eq!(store.format_version(), 1);
    // M1 had no send-only folders and kept no uncommitted sequences or compaction history.
    let state = PlannerState {
        epoch: store.epoch().unwrap(),
        out_of_sync: Vec::new(),
        uncommitted: Vec::new(),
        bases: Vec::new(),
        own_records: Vec::new(),
        sources: Vec::new(),
        ..sample_state()
    };
    store.save_folder_state("photos", &state).unwrap();
    let a = key(1);
    let batch = batch(&a, "photos", 10, 1, 2);
    store.put_batch(&batch).unwrap();
    let entries = log_entries();
    store.put_log_entries(&entries).unwrap();
    store.put_peer_key(&a.public()).unwrap();
    store.save_known("photos", &[(nfc("a"), known(1))]).unwrap();
    let (epoch, id) = (store.epoch().unwrap(), store.store_id());
    drop(store);
    let names_v1 = table_names(&path);
    assert!(
        FORMAT_2_TABLES
            .iter()
            .all(|name| !names_v1.contains(&(*name).to_owned()))
    );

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
        assert_eq!(store.peer_key(&fp(&a)).unwrap(), Some(a.public()));
        assert_eq!(store.load_known::<Known>("photos").unwrap().len(), 1);
        assert_eq!(store.store_id(), id);
    };

    for _ in 0..2 {
        let store = Store::open(&path).unwrap();
        assert_eq!(store.format_version(), 2);
        check_v1_data(&store);
        assert_eq!(store.epoch().unwrap(), epoch);
        assert_eq!(store.vacuum_archives().unwrap(), 0);
    }
    let mut names_v2 = names_v1.clone();
    names_v2.extend(FORMAT_2_TABLES.map(str::to_owned));
    names_v2.sort();
    assert_eq!(table_names(&path), names_v2);
    assert!(matches!(
        Store::open_with(&path, &[]),
        Err(StoreError::NewerFormat {
            found: 2,
            supported: 1
        })
    ));

    Store::roll_back(&path, MIGRATIONS, 1).unwrap();
    let file = std::fs::read(&path).unwrap();
    Store::roll_back(&path, MIGRATIONS, 1).unwrap();
    assert!(
        std::fs::read(&path).unwrap() == file,
        "a no-op roll-back wrote"
    );
    assert_eq!(table_names(&path), names_v1);
    let store = Store::open_with(&path, &[]).unwrap();
    assert_eq!(store.format_version(), 1);
    check_v1_data(&store);
    assert!(store.epoch().unwrap() > epoch);
    drop(store);

    // Each step on its own gives the same result when run twice.
    let db = Database::open(&path).unwrap();
    let txn = db.begin_write().unwrap();
    for _ in 0..2 {
        (MIGRATIONS[0].up)(&txn).unwrap();
    }
    for _ in 0..2 {
        (MIGRATIONS[0].down)(&txn).unwrap();
    }
    txn.commit().unwrap();
    drop(db);
    assert_eq!(table_names(&path), names_v1);
}

/// `vacuum_archives` empties both archives and reports how many rows they held.
#[test]
fn vacuum_empties_the_archives() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let entries = log_entries();
    store.put_log_entries(&entries).unwrap();
    assert_eq!(store.vacuum_archives().unwrap(), 0);
    drop(store);

    let db = Database::open(&path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut log = txn.open_table(LOG_ARCHIVE).unwrap();
        for (index, entry) in entries.iter().enumerate() {
            log.insert(&[index as u8; 48], entry.to_bytes().unwrap().as_slice())
                .unwrap();
        }
        let mut batches = txn.open_table(BATCH_ARCHIVE).unwrap();
        batches
            .insert(("photos", &[1; 48], 1, 1), [1u8].as_slice())
            .unwrap();
    }
    txn.commit().unwrap();
    drop(db);

    let store = Store::open(&path).unwrap();
    assert_eq!(store.vacuum_archives().unwrap(), 3);
    assert_eq!(store.vacuum_archives().unwrap(), 0);
    assert_eq!(store.log_entries().unwrap(), entries);
}

/// Rolling back to format 1, which has no send-only folders, keeps a send-only device's
/// out-of-sync records as pending records, which that build merges. The uncommitted
/// sequences go; the roll-back resets every folder anyway.
#[test]
fn rolling_back_keeps_out_of_sync_records_as_pending() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let state = PlannerState {
        epoch: store.epoch().unwrap(),
        ..sample_state()
    };
    store.save_folder_state("photos", &state).unwrap();
    assert_eq!(
        store.load_folder_state("photos").unwrap(),
        Some(state.clone())
    );
    drop(store);

    Store::roll_back(&path, MIGRATIONS, 1).unwrap();
    let store = Store::open_with(&path, &[]).unwrap();
    let mut pending = state.pending.clone();
    pending.extend(state.out_of_sync.iter().cloned());
    let expected = PlannerState {
        pending,
        out_of_sync: Vec::new(),
        uncommitted: Vec::new(),
        bases: Vec::new(),
        own_records: Vec::new(),
        sources: Vec::new(),
        ..state
    };
    assert_eq!(store.load_folder_state("photos").unwrap(), Some(expected));
}

/// Pins the stored bytes of the tables version 1 created, and of `out_of_sync` and
/// `folder_uncommitted` from version 2, so a changed stored type (from syncroh-core too) fails
/// here unless it comes with a migration and a new format byte. Long
/// rows are pinned by their SHA-384; signatures are fixed bytes, since ML-DSA signing is
/// randomized.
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
        base: None,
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
    let out_of_sync_row = txn
        .open_table(OUT_OF_SYNC)
        .unwrap()
        .get(("photos", "held".as_bytes()))
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let mut uncommitted_key = fp(&key(2)).as_bytes().to_vec();
    uncommitted_key.extend_from_slice(&10u64.to_be_bytes());
    uncommitted_key.extend_from_slice(&3u64.to_be_bytes());
    let uncommitted_row = txn
        .open_table(FOLDER_UNCOMMITTED)
        .unwrap()
        .get(("photos", uncommitted_key.as_slice()))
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
        hex(&sha384(&[&out_of_sync_row])),
        "02420b643571aae5819681f3660f674761c9dd9c793f858d4f53f4fb66b158f66cbab0b523472376a9380faf5fa43416"
    );
    assert_eq!(
        hex(&uncommitted_row),
        "0130f997d440d5797c05334a264e3c34e37bd679bd5645890a608c84e8b87d489b65b101577af91dea41f5a8575a3f6135f80a0300"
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
