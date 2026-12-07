// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Stored acknowledgements (plan M2 decision 3): maxima per key, replays and older acker
//! epochs ignored, a newer acker epoch replacing the older one's rows, removed members dropped,
//! progress of devices outside the spec not stored.

mod store_support;

use store_support::*;
use syncroh_core::ack::{AckedProgress, SignedAck};
use syncroh_core::crypto::{Fingerprint, SigningKey};
use syncroh_node::store::{Store, StoreError, StoredAck};

const NOW: u64 = 1_800_000_000;

fn ack(acker: &SigningKey, epoch: u64, issued_s: u64, progress: &[(u8, u64)]) -> SignedAck {
    let progress = progress
        .iter()
        .map(|&(author, next_seq)| AckedProgress {
            author: fp(&key(author)),
            epoch: 10,
            next_seq,
        })
        .collect();
    let cluster = fp(&key(99));
    SignedAck::sign(
        acker,
        &cluster,
        "photos".to_owned(),
        epoch,
        issued_s,
        progress,
    )
    .unwrap()
}

/// Stores `ack` as from a cluster whose spec lists every device.
fn put(store: &Store, ack: &SignedAck, now_s: u64) -> Result<bool, StoreError> {
    store.put_ack(ack, now_s, |_| true)
}

fn of(store: &Store, acker: &SigningKey) -> Option<StoredAck> {
    let acker = fp(acker);
    store
        .folder_acks("photos")
        .unwrap()
        .into_iter()
        .find(|stored| stored.acker == acker)
}

fn next_seqs(stored: &StoredAck) -> Vec<(Fingerprint, u64)> {
    stored
        .progress
        .iter()
        .map(|progress| (progress.author, progress.next_seq))
        .collect()
}

#[test]
fn maxima_are_kept_and_replays_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let a = key(1);
    let first = ack(&a, 5, NOW - 100, &[(2, 4)]);
    assert!(put(&store, &first, NOW).unwrap());
    let stored = of(&store, &a).unwrap();
    assert_eq!((stored.acker_epoch, stored.heard_s), (5, NOW - 100));
    assert_eq!(next_seqs(&stored), vec![(fp(&key(2)), 4)]);

    // The same acknowledgement again, or an older one, changes nothing.
    assert!(!put(&store, &first, NOW).unwrap());
    assert!(!put(&store, &ack(&a, 5, NOW - 200, &[(2, 3)]), NOW).unwrap());
    assert_eq!(of(&store, &a).unwrap(), stored);

    let newer = ack(&a, 5, NOW - 50, &[(2, 6), (3, 2)]);
    assert!(put(&store, &newer, NOW).unwrap());
    // Signed later but lower for one key: the heard time rises, the maximum stays.
    let lower = ack(&a, 5, NOW - 10, &[(2, 5)]);
    assert!(put(&store, &lower, NOW).unwrap());
    let stored = of(&store, &a).unwrap();
    assert_eq!(stored.heard_s, NOW - 10);
    assert_eq!(stored.latest, lower);
    let mut expected = vec![(fp(&key(2)), 6), (fp(&key(3)), 2)];
    expected.sort();
    let mut got = next_seqs(&stored);
    got.sort();
    assert_eq!(got, expected);

    // A signing time ahead of this device's clock counts only up to the clock.
    assert!(put(&store, &ack(&a, 5, NOW + 9999, &[]), NOW).unwrap());
    assert_eq!(of(&store, &a).unwrap().heard_s, NOW);
}

#[test]
fn a_newer_acker_epoch_replaces_the_older_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let a = key(1);
    assert!(put(&store, &ack(&a, 5, NOW - 100, &[(2, 6), (3, 2)]), NOW).unwrap());

    // After an index reset the acker starts over in epoch 6: its epoch 5 rows go.
    assert!(put(&store, &ack(&a, 6, NOW - 50, &[(2, 1)]), NOW).unwrap());
    let stored = of(&store, &a).unwrap();
    assert_eq!(stored.acker_epoch, 6);
    assert_eq!(next_seqs(&stored), vec![(fp(&key(2)), 1)]);

    // A late acknowledgement from epoch 5 is ignored, even a higher one.
    assert!(!put(&store, &ack(&a, 5, NOW, &[(2, 9)]), NOW).unwrap());
    assert_eq!(of(&store, &a).unwrap(), stored);
}

#[test]
fn removed_members_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let (a, c) = (key(1), key(3));
    put(&store, &ack(&a, 5, NOW, &[(2, 6)]), NOW).unwrap();
    put(&store, &ack(&c, 5, NOW, &[(2, 4)]), NOW).unwrap();
    let removed = fp(&c);
    assert_eq!(store.retain_acks(|_, acker| *acker != removed).unwrap(), 1);
    assert!(of(&store, &a).is_some());
    assert!(of(&store, &c).is_none());

    // A device that comes back starts from nothing.
    assert!(put(&store, &ack(&c, 5, NOW, &[(2, 1)]), NOW).unwrap());
    assert_eq!(next_seqs(&of(&store, &c).unwrap()), vec![(fp(&key(2)), 1)]);

    store.remove_folder("photos").unwrap();
    assert!(store.folder_acks("photos").unwrap().is_empty());
}

/// An acknowledgement signed before the stored latest one may still raise a value, and is
/// then passed on, but the latest one stays what new sessions are offered.
#[test]
fn an_older_ack_raises_values_but_does_not_replace_the_latest() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let a = key(1);
    let newer = ack(&a, 5, NOW - 50, &[(2, 6)]);
    assert!(put(&store, &newer, NOW).unwrap());
    let older = ack(&a, 5, NOW - 80, &[(3, 5)]);
    assert!(put(&store, &older, NOW).unwrap());
    let stored = of(&store, &a).unwrap();
    assert_eq!(stored.latest, newer);
    assert_eq!(stored.heard_s, NOW - 50);
    let mut expected = vec![(fp(&key(2)), 6), (fp(&key(3)), 5)];
    expected.sort();
    let mut got = next_seqs(&stored);
    got.sort();
    assert_eq!(got, expected);
}

/// An acknowledgement signed ahead of this device's clock is passed on once: hearing it again
/// as the clock moves raises nothing, so it cannot circle between devices.
#[test]
fn an_ack_from_the_future_is_passed_on_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let a = key(1);
    let ahead = ack(&a, 5, NOW + 9999, &[(2, 4)]);
    assert!(put(&store, &ahead, NOW).unwrap());
    assert!(!put(&store, &ahead, NOW + 1).unwrap());
    assert!(!put(&store, &ahead, NOW + 60).unwrap());
    assert_eq!(of(&store, &a).unwrap().heard_s, NOW);

    // One signed later still is new and counts up to the clock.
    assert!(put(&store, &ack(&a, 5, NOW + 10_000, &[]), NOW + 60).unwrap());
    assert_eq!(of(&store, &a).unwrap().heard_s, NOW + 60);
}

/// Progress for an author the spec does not list is not stored, so a member cannot make its
/// peers keep rows for made-up devices; the signed acknowledgement itself is kept whole.
#[test]
fn progress_of_unknown_authors_is_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(db_path(&dir)).unwrap();
    let a = key(1);
    let known = fp(&key(2));
    let mixed = ack(&a, 5, NOW - 10, &[(2, 4), (3, 9), (4, 9)]);
    assert!(
        store
            .put_ack(&mixed, NOW, |author| *author == known)
            .unwrap()
    );
    let stored = of(&store, &a).unwrap();
    assert_eq!(next_seqs(&stored), vec![(known, 4)]);
    assert_eq!(stored.latest, mixed);

    // Raising only an unknown author's progress raises nothing.
    let unknown_only = ack(&a, 5, NOW - 10, &[(3, 20)]);
    assert!(
        !store
            .put_ack(&unknown_only, NOW, |author| *author == known)
            .unwrap()
    );
    assert_eq!(next_seqs(&of(&store, &a).unwrap()), vec![(known, 4)]);
}

/// A format 1 store has no acknowledgement tables; reading finds none.
#[test]
fn format_1_store_has_no_acks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(db_path(&dir), &[]).unwrap();
    assert!(store.folder_acks("photos").unwrap().is_empty());
    store.remove_folder("photos").unwrap();
}
