// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Bases in the store (M2 decision 2): stored with their marker, archiving the replaced
//! epochs, refusing them afterwards, and blocking a roll-back.

mod store_support;

use store_support::*;
use syncroh_core::index::{BaseInfo, SignedBatch};
use syncroh_node::store::{BatchOutcome, MIGRATIONS, Store, StoreError};

fn base(author: &syncroh_core::crypto::SigningKey, replaced_epoch: u64, len: u64) -> SignedBatch {
    let root = fp(&key(99));
    let info = BaseInfo {
        replaced_epoch,
        final_seq: 9,
        records: len,
    };
    SignedBatch::sign_base(author, &root, "photos".to_owned(), records(1, len), info).unwrap()
}

#[test]
fn a_base_archives_the_replaced_epochs_and_is_served_with_its_marker() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let (a, b) = (key(1), key(2));
    for epoch in [9, 10] {
        assert_eq!(
            store.put_batch(&batch(&a, "photos", epoch, 1, 3)).unwrap(),
            BatchOutcome::New
        );
    }
    store.put_batch(&batch(&b, "photos", 10, 1, 3)).unwrap();
    let base = base(&a, 10, 2);
    assert_eq!(store.put_batch(&base).unwrap(), BatchOutcome::New);

    let epochs = store.batch_epochs("photos").unwrap();
    assert_eq!(epochs, {
        let mut expected = vec![(fp(&a), 11), (fp(&b), 10)];
        expected.sort();
        expected
    });
    let served = store.batches_from("photos", &fp(&a), 11, 1, ALL).unwrap();
    assert_eq!(served, vec![base.clone()]);
    assert_eq!(served[0].base, base.base);
    assert!(
        store
            .batches_from("photos", &fp(&a), 10, 1, ALL)
            .unwrap()
            .is_empty()
    );

    // A stale relay of a replaced epoch is not stored again.
    assert_eq!(
        store.put_batch(&batch(&a, "photos", 10, 4, 1)).unwrap(),
        BatchOutcome::Replaced
    );
    assert_eq!(
        store.put_batch(&batch(&a, "photos", 8, 1, 1)).unwrap(),
        BatchOutcome::Replaced
    );
    assert!(
        store
            .batches_from("photos", &fp(&a), 10, 1, ALL)
            .unwrap()
            .is_empty()
    );
    // The archive keeps the replaced batches until `store vacuum`.
    assert_eq!(store.vacuum_archives().unwrap(), 2);
}

#[test]
fn a_store_that_holds_a_base_refuses_to_roll_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let a = key(1);
    store.put_batch(&batch(&a, "photos", 10, 1, 3)).unwrap();
    store.put_batch(&base(&a, 10, 2)).unwrap();
    store.vacuum_archives().unwrap();
    drop(store);
    let refused = Store::roll_back(&path, MIGRATIONS, 1);
    assert!(
        matches!(&refused, Err(StoreError::Migration { source, .. })
            if matches!(**source, StoreError::CompactedTooNew(1))),
        "{refused:?}"
    );
    assert_eq!(Store::open(&path).unwrap().format_version(), 2);
}

#[test]
fn a_state_saved_before_history_was_tracked_gets_it_from_the_batches() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let (me, other) = (key(1), key(2));
    store.put_batch(&batch(&me, "photos", 10, 1, 2)).unwrap();
    store.put_batch(&batch(&other, "photos", 7, 1, 2)).unwrap();
    store.put_batch(&base(&other, 7, 1)).unwrap();
    let history = store.folder_history("photos", &fp(&me)).unwrap();
    let own: Vec<(u64, String)> = history
        .own_records
        .iter()
        .map(|own| (own.epoch, own.record.path.to_string()))
        .collect();
    assert_eq!(own, vec![(10, "f1".to_owned()), (10, "f2".to_owned())]);
    let f1 = history
        .sources
        .iter()
        .find(|path| path.path.as_str() == "f1")
        .unwrap();
    let sources: Vec<(syncroh_core::crypto::Fingerprint, u64)> = f1
        .sources
        .iter()
        .map(|source| (source.author, source.epoch))
        .collect();
    let mut expected = vec![(fp(&me), 10), (fp(&other), 8)];
    expected.sort();
    assert_eq!(sources, expected);
    assert_eq!(history.bases.len(), 1);
    assert_eq!(history.bases[0].base.replaced_epoch, 7);
}
