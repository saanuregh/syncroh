// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Who may change what: folder membership, removed authors and cloned identities
//! (decisions 30 and 50).

mod planner_support;

use planner_support::*;

fn paused(commands: &[Command]) -> bool {
    commands
        .iter()
        .any(|command| matches!(command, Command::PauseFolder(_)))
}

fn rejected_as_clone(commands: &[Command]) -> bool {
    reports(commands).iter().any(|report| {
        matches!(
            report,
            StatusEvent::BatchRejected {
                reason: RejectReason::ClonedIdentity { .. },
                ..
            }
        )
    })
}

/// This device's own batch for another folder, replayed into this one, is a wrong-folder
/// batch, not a clone: no member can stop a folder that way.
#[test]
fn own_batch_for_another_folder_is_rejected_without_stopping() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let mine = record(&world.local, "a.jpg", Some(1), 10);
    let music = SignedBatch::sign(
        &world.local,
        &world.root,
        "music".to_owned(),
        1,
        1,
        vec![FileRecord {
            sequence: 1,
            ..mine
        }],
    )
    .unwrap();
    let commands = planner.handle(at(1), Event::RemoteBatch(music));
    assert!(!paused(&commands), "{commands:?}");
    assert!(matches!(
        reports(&commands).as_slice(),
        [StatusEvent::BatchRejected {
            reason: RejectReason::WrongFolder,
            ..
        }]
    ));
}

/// A batch with this device's identity that it never signed stops the folder, and the stop
/// survives a restart.
#[test]
fn cloned_identity_stop_survives_a_restart() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let forged = record(&world.local, "a.jpg", Some(1), 10);
    let commands = planner.handle(at(1), batch_in(&world, &world.local, 1, 1, vec![forged]));
    assert!(commands.contains(&Command::PauseFolder(PauseReason::ClonedIdentity)));
    assert!(rejected_as_clone(&commands));

    let (mut restored, commands) = Planner::restore(
        world.config(),
        world.local.clone(),
        &world.spec(Vec::new()),
        planner.state(),
    )
    .unwrap();
    assert_eq!(
        commands,
        vec![Command::PauseFolder(PauseReason::ClonedIdentity)]
    );
    let commands = restored.handle(at(2), full_scan(vec![file("b.jpg", 2, 10)]));
    assert!(commands.is_empty(), "{commands:?}");
}

/// Two valid batches with one author, epoch and sequence but other records: the author's
/// key is on two devices. That author is refused until the spec changes; this folder keeps
/// running.
#[test]
fn two_versions_of_a_sequence_refuse_the_author() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let first = record(&world.peer, "a.jpg", Some(1), 10);
    let other = record(&world.peer, "b.jpg", Some(2), 10);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![first]));
    let commands = planner.handle(at(2), batch(&world, &world.peer, 1, vec![other]));
    assert!(rejected_as_clone(&commands), "{commands:?}");
    assert!(!paused(&commands));
    assert!(planner.entry(&path("b.jpg")).is_none());

    let later = record(&world.peer, "c.jpg", Some(3), 10);
    let commands = planner.handle(at(3), batch(&world, &world.peer, 2, vec![later.clone()]));
    assert!(rejected_as_clone(&commands), "{commands:?}");

    planner.handle(at(4), Event::SpecChanged(world.spec(Vec::new())));
    let commands = planner.handle(at(5), batch(&world, &world.peer, 2, vec![later]));
    assert_eq!(fetched(&commands), vec![("c.jpg".to_owned(), hash(3))]);
}

/// After an index reset, the folder's only member leaves the pull without a peer answering.
#[test]
fn only_member_leaves_the_pull_alone() {
    let world = World::new();
    let mut spec = world.spec(Vec::new());
    let local = world.local.public().fingerprint();
    spec.folders.get_mut(FOLDER).unwrap().members = BTreeSet::from([local]);
    let mut planner = Planner::new(world.config(), world.local.clone(), &spec).unwrap();
    planner.handle(at(0), full_scan(Vec::new()));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    let commands = planner.handle(at(2), Event::PullDone { answered: 0 });
    assert_eq!(commands, vec![Command::Rescan(ScanScope::Full)]);

    // With other members it waits for one of them.
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    assert!(
        planner
            .handle(at(2), Event::PullDone { answered: 0 })
            .is_empty()
    );
}

/// Decision 50: `peer` is removed, then `desk` relays a resolution carrying content `peer`
/// wrote. That content neither wins over this device's own nor is published again.
#[test]
fn removed_author_content_neither_wins_nor_is_republished() {
    let world = World::new();
    let mut relayed = record(&world.peer, "a.jpg", Some(2), 500);
    relayed
        .version
        .bump(DeviceShort::of(&world.desk.public().fingerprint()), T0 + 5)
        .unwrap();
    let relay = || batch(&world, &world.desk, 1, vec![relayed.clone()]);

    // While `peer` is a member, its newer content wins.
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    let commands = planner.handle(at(2), relay());
    assert_eq!(fetched(&commands), vec![("a.jpg".to_owned(), hash(2))]);

    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    let mut spec = world.spec(Vec::new());
    let peer = world.peer.public().fingerprint();
    spec.devices.remove(&peer);
    spec.folders.get_mut(FOLDER).unwrap().members.remove(&peer);
    planner.handle(at(1), Event::SpecChanged(spec));
    let commands = planner.handle(at(2), relay());
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    let entry = &planner.entry(&path("a.jpg")).unwrap().record;
    assert_eq!(entry.content, Some(hash(1)));
    let removed = DeviceShort::of(&peer);
    let republished = commands.iter().any(|command| {
        matches!(command, Command::SendBatch(batch)
            if batch.records.iter().any(|record| record.modified_by == removed))
    });
    assert!(!republished, "{commands:?}");
}

/// A store lost while the clock was behind picks a new epoch below this device's old ones.
/// While resyncing, its own older batches relayed back from a higher epoch raise the epoch
/// instead of stopping the folder; outside a resync the same batch still stops it.
#[test]
fn own_higher_epoch_batch_during_resync_raises_the_epoch() {
    let world = World::new();
    let old_own = || {
        batch_in(
            &world,
            &world.local,
            9,
            1,
            vec![record(&world.local, "a.jpg", Some(1), 10)],
        )
    };

    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    let commands = planner.handle(at(2), old_own());
    assert!(
        commands.contains(&Command::RaiseEpoch { seen: 9, epoch: 10 }),
        "{commands:?}"
    );
    assert!(!paused(&commands), "{commands:?}");
    assert_eq!(planner.state().epoch, 10);
    assert!(planner.entry(&path("a.jpg")).is_some());

    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let commands = planner.handle(at(1), old_own());
    assert!(paused(&commands), "{commands:?}");
}
