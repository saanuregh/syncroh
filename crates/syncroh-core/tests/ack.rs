// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed acknowledgements (M2 decision 3): signing, verification and the membership check.

mod planner_support;

use planner_support::*;
use syncroh_core::ack::{AckError, AckedProgress, MAX_ACK_PROGRESS, SignedAck};
use syncroh_core::crypto::{AlgorithmId, Signature};

fn progress(author: &SigningKey, next_seq: u64) -> AckedProgress {
    AckedProgress {
        author: author.public().fingerprint(),
        epoch: 7,
        next_seq,
    }
}

fn ack_by(world: &World, acker: &SigningKey) -> SignedAck {
    SignedAck::sign(
        acker,
        &world.root,
        FOLDER.to_owned(),
        3,
        T0,
        vec![progress(&world.desk, 4), progress(&world.peer, 9)],
    )
    .unwrap()
}

#[test]
fn signed_ack_verifies_for_a_member() {
    let world = World::new();
    let spec = world.spec(Vec::new());
    let ack = ack_by(&world, &world.peer);
    assert_eq!(ack.acker, world.peer.public().fingerprint());
    let mut sorted = ack.progress.clone();
    sorted.sort();
    assert_eq!(ack.progress, sorted);
    ack.verify(&world.root).unwrap();
    ack.check(&world.root, &spec).unwrap();
}

#[test]
fn forged_acks_are_refused() {
    let world = World::new();
    let ack = ack_by(&world, &world.peer);

    let mut raised = ack.clone();
    raised.progress[0].next_seq += 1;
    assert!(matches!(
        raised.verify(&world.root),
        Err(AckError::Crypto(_))
    ));

    let mut newer = ack.clone();
    newer.issued_s += 1;
    assert!(matches!(
        newer.verify(&world.root),
        Err(AckError::Crypto(_))
    ));

    let mut bad_signature = ack.clone();
    bad_signature.signature = Signature::from_bytes(AlgorithmId::MlDsa87, vec![0x5a; 4627]);
    assert!(matches!(
        bad_signature.verify(&world.root),
        Err(AckError::Crypto(_))
    ));

    // Another device's key under the peer's name, or the peer's name re-signed by desk.
    let mut wrong_key = ack.clone();
    wrong_key.acker_key = world.desk.public();
    assert!(matches!(
        wrong_key.verify(&world.root),
        Err(AckError::AckerMismatch)
    ));
    let mut impersonated = ack_by(&world, &world.desk);
    impersonated.acker = world.peer.public().fingerprint();
    assert!(matches!(
        impersonated.verify(&world.root),
        Err(AckError::AckerMismatch)
    ));

    let other_cluster = key(9, "root").public().fingerprint();
    assert!(matches!(
        ack.verify(&other_cluster),
        Err(AckError::WrongCluster)
    ));
    let mut moved = ack.clone();
    moved.cluster_id = other_cluster;
    assert!(matches!(
        moved.verify(&other_cluster),
        Err(AckError::Crypto(_))
    ));
}

#[test]
fn acks_of_non_members_and_removed_devices_are_refused() {
    let world = World::new();
    let spec = world.spec(Vec::new());
    // tv is enrolled without the folder; stranger is not in the spec at all.
    for acker in [&world.tv, &world.stranger] {
        let ack = ack_by(&world, acker);
        ack.verify(&world.root).unwrap();
        assert!(matches!(
            ack.check(&world.root, &spec),
            Err(AckError::NotMember)
        ));
    }
    let mut removed = spec.clone();
    removed.devices.remove(&world.peer.public().fingerprint());
    assert!(matches!(
        ack_by(&world, &world.peer).check(&world.root, &removed),
        Err(AckError::NotMember)
    ));
}

#[test]
fn malformed_progress_is_refused() {
    let world = World::new();
    let mut ack = ack_by(&world, &world.peer);
    ack.progress.reverse();
    assert!(matches!(ack.verify(&world.root), Err(AckError::Unsorted)));
    ack.progress = vec![progress(&world.peer, 1), progress(&world.peer, 2)];
    assert!(matches!(ack.verify(&world.root), Err(AckError::Unsorted)));

    let too_many = (0..=MAX_ACK_PROGRESS as u64)
        .map(|epoch| AckedProgress {
            epoch,
            ..progress(&world.peer, 1)
        })
        .collect();
    let signed = SignedAck::sign(&world.peer, &world.root, FOLDER.to_owned(), 3, T0, too_many);
    assert!(matches!(signed, Err(AckError::TooLong(_))));
}
