// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The plan's crash test is in `store_crash.rs`; the file format tests are in `store_format.rs`.

mod store_support;

use std::time::Duration;

use store_support::*;
use syncroh_core::log::{Entry, EntryBody, LogHash};
use syncroh_core::spec::ClusterSpec;
use syncroh_node::store::{BatchOutcome, Store, StoreError};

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
