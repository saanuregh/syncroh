// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A stored log pruned by a snapshot (plan M2 decisions 13, 14): the archive, vacuum, a
//! restart, and the format roll-back it blocks.

mod store_support;

use store_support::*;
use syncroh_core::log::{Entry, EntryBody, Log, LogHash};
use syncroh_node::store::{MIGRATIONS, Store, StoreError};

/// The stored test log and a root-signed snapshot of its head.
fn pruned_log() -> (Vec<Entry>, Entry) {
    let entries = log_entries();
    let root = key(50);
    let log = Log::verify_from_root(&fp(&root), &entries).unwrap();
    let mut snapshot = log.snapshot().unwrap();
    snapshot.sign(&root).unwrap();
    (entries, snapshot)
}

#[test]
fn a_snapshot_archives_the_entries_before_it_until_vacuum() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let (entries, snapshot) = pruned_log();
    store.put_log_entries(&entries).unwrap();
    store
        .put_log_entries(std::slice::from_ref(&snapshot))
        .unwrap();
    assert_eq!(
        store
            .rebase_log(std::slice::from_ref(&snapshot), &[])
            .unwrap(),
        2
    );
    assert_eq!(store.log_entries().unwrap(), vec![snapshot.clone()]);
    let mut archived = store.archived_log_hashes().unwrap();
    archived.sort();
    let mut expected: Vec<LogHash> = entries.iter().map(|e| e.hash().unwrap()).collect();
    expected.sort();
    assert_eq!(archived, expected);
    // Running it again changes nothing.
    assert_eq!(
        store
            .rebase_log(std::slice::from_ref(&snapshot), &[])
            .unwrap(),
        0
    );

    // An entry whose parent was pruned is stored once the log starts from a snapshot.
    let late = Entry::new(
        entries[0].hash().unwrap(),
        EntryBody::AdminRevoke {
            device: fp(&key(1)),
        },
    );
    store.put_log_entries(std::slice::from_ref(&late)).unwrap();
    drop(store);

    // A restart reads the log from the snapshot.
    let store = Store::open(&path).unwrap();
    let stored = store.log_entries().unwrap();
    assert_eq!(stored, vec![snapshot.clone(), late]);
    let log = Log::verify_from_root(&fp(&key(50)), &stored[..1]).unwrap();
    assert_eq!(log.start_hash(), snapshot.hash().unwrap());
    assert_eq!(store.vacuum_archives().unwrap(), 2);
    assert!(store.archived_log_hashes().unwrap().is_empty());
    assert_eq!(store.log_entries().unwrap().len(), 2);
}

/// Format version 1 cannot read a log that starts from a snapshot, so the roll-back refuses
/// and leaves the store as it was.
#[test]
fn roll_back_is_refused_once_the_log_starts_from_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let (entries, snapshot) = pruned_log();
    store.put_log_entries(&entries).unwrap();
    store
        .rebase_log(std::slice::from_ref(&snapshot), &entries)
        .unwrap();
    drop(store);

    let refused = Store::roll_back(&path, MIGRATIONS, 1);
    assert!(matches!(
        refused,
        Err(StoreError::Migration { source, .. })
            if matches!(*source, StoreError::LogSnapshotTooNew(1))
    ));
    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 2);
    assert_eq!(store.log_entries().unwrap(), vec![snapshot]);
    assert_eq!(store.archived_log_hashes().unwrap().len(), 2);
}

/// Format version 1 cannot decode a log entry of version 2 (a root rotation, a raised minimum
/// version, send-only folders), so the roll-back refuses while one is stored.
#[test]
fn roll_back_is_refused_while_a_newer_entry_version_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let mut entries = log_entries();
    let mut newer = Entry::new(
        entries[1].hash().unwrap(),
        EntryBody::AdminRevoke {
            device: fp(&key(1)),
        },
    );
    newer.version = 2;
    newer.sign(&key(50)).unwrap();
    entries.push(newer);
    store.put_log_entries(&entries).unwrap();
    drop(store);

    let refused = Store::roll_back(&path, MIGRATIONS, 1);
    assert!(
        matches!(
            &refused,
            Err(StoreError::Migration { source, .. })
                if matches!(**source, StoreError::LogEntryTooNew(1))
        ),
        "{refused:?}"
    );
    let store = Store::open(&path).unwrap();
    assert_eq!(store.format_version(), 2);
    assert_eq!(store.log_entries().unwrap(), entries);
}
