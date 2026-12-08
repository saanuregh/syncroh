// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Behaviour tests that drive `Planner::handle` and check the commands it returns.

mod planner_support;

use planner_support::*;

#[test]
fn first_sync_merges_identical_and_copies_different() {
    let world = World::new();
    let mut planner = world.planner();
    let scan = full_scan(vec![
        file("same.jpg", 1, 100),
        file("diff.jpg", 2, 100),
        file("kept.jpg", 4, 100),
    ]);
    let commands = planner.handle(at(0), scan);
    assert_eq!(sent_paths(&commands).len(), 3);

    // The peer has the same `same.jpg`, a newer different `diff.jpg`, a file this device
    // lacks, and a tombstone for `kept.jpg`.
    let records = vec![
        record(&world.peer, "same.jpg", Some(1), 100),
        record(&world.peer, "diff.jpg", Some(3), 200),
        record(&world.peer, "new.jpg", Some(5), 100),
        record(&world.peer, "kept.jpg", None, 300),
    ];
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, records));
    assert_eq!(
        fetched(&commands),
        vec![
            ("diff.jpg".to_owned(), hash(3)),
            ("new.jpg".to_owned(), hash(5))
        ],
        "identical content needs no transfer: {commands:?}"
    );
    assert!(
        !commands
            .iter()
            .any(|c| matches!(c, Command::MoveToTrash(_) | Command::Replace(_))),
        "first sync deletes nothing: {commands:?}"
    );
    // The local edit beats the tombstone, and the identical `same.jpg` merges to one author;
    // this device publishes both resolutions (decision 64), each naming the content's author.
    assert_eq!(
        sent_paths(&commands),
        vec![
            ("same.jpg".to_owned(), false),
            ("kept.jpg".to_owned(), false)
        ],
        "{commands:?}"
    );
    let kept = &planner.entry(&path("kept.jpg")).unwrap().record;
    assert!(!kept.deleted);
    let tombstone = record(&world.peer, "kept.jpg", None, 300);
    assert!(tombstone.version.seen_by(&kept.version));

    let commands = planner.handle(at(2), Event::BlocksReady { content: hash(3) });
    let [Command::Replace(plan)] = commands.as_slice() else {
        panic!("expected one replace: {commands:?}");
    };
    assert_eq!(plan.record.path, path("diff.jpg"));
    assert_eq!(plan.record.content, Some(hash(3)));
    assert_eq!(
        plan.expected,
        DiskState::File {
            content: Some(hash(2)),
            size: 10,
            mtime_ns: 100 * SECOND,
            exec: false,
        }
    );
    let OldFile::ConflictCopy(copy) = &plan.old else {
        panic!("the local loser is kept as a copy: {plan:?}");
    };
    assert!(
        copy.as_str()
            .starts_with("diff.syncroh-conflict-19700101-000140-")
    );
    assert!(copy.as_str().ends_with("-02020202.jpg"));
}

#[test]
fn unauthorized_batch_rejected() {
    let world = World::new();
    let forbid_secret = PolicyFile {
        name: "secret.cedar".to_owned(),
        source: r#"forbid (principal, action == Action::"Write", resource)
            when { context.path like "secret/*" };"#
            .to_owned(),
    };
    let mut planner = world.planner_with(GuardSettings::default(), vec![forbid_secret]);
    planner.handle(at(0), full_scan(Vec::new()));

    let rejected = |commands: &[Command]| -> Vec<RejectReason> {
        assert!(!commands.iter().any(touches_disk), "{commands:?}");
        commands
            .iter()
            .filter_map(|command| match command {
                Command::Report(StatusEvent::BatchRejected { reason, .. }) => Some(reason.clone()),
                _ => None,
            })
            .collect()
    };

    // Receive-only device.
    let commands = planner.handle(
        at(1),
        batch(
            &world,
            &world.nas,
            1,
            vec![record(&world.nas, "a.jpg", Some(1), 1)],
        ),
    );
    assert!(matches!(
        rejected(&commands).as_slice(),
        [RejectReason::Unauthorized { deleted: false, .. }]
    ));

    // Enrolled, but not on the folder.
    let commands = planner.handle(
        at(1),
        batch(
            &world,
            &world.tv,
            1,
            vec![record(&world.tv, "b.jpg", Some(1), 1)],
        ),
    );
    assert!(matches!(
        rejected(&commands).as_slice(),
        [RejectReason::Unauthorized { .. }]
    ));

    // Not enrolled at all.
    let stranger = record(&world.stranger, "c.jpg", Some(1), 1);
    let commands = planner.handle(at(1), batch(&world, &world.stranger, 1, vec![stranger]));
    assert_eq!(rejected(&commands), vec![RejectReason::UnknownAuthor]);

    // A member's batch with one forbidden path is rejected whole.
    let records = vec![
        record(&world.peer, "ok.jpg", Some(1), 1),
        record(&world.peer, "secret/key.txt", Some(2), 1),
    ];
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, records));
    assert_eq!(
        rejected(&commands),
        vec![RejectReason::Unauthorized {
            path: path("secret/key.txt"),
            deleted: false
        }]
    );

    // A forged signature.
    let Event::RemoteBatch(mut forged) = batch(
        &world,
        &world.peer,
        2,
        vec![record(&world.peer, "d.jpg", Some(1), 1)],
    ) else {
        unreachable!()
    };
    forged.records[0].content = Some(hash(9));
    let commands = planner.handle(at(1), Event::RemoteBatch(forged));
    assert!(matches!(
        rejected(&commands).as_slice(),
        [RejectReason::BadSignature(_)]
    ));

    // Counters absurdly far ahead.
    let mut ahead = record(&world.peer, "e.jpg", Some(1), 1);
    ahead
        .version
        .bump(
            DeviceShort::of(&world.peer.public().fingerprint()),
            u64::MAX - 1,
        )
        .unwrap();
    let commands = planner.handle(at(1), batch(&world, &world.peer, 2, vec![ahead]));
    assert!(matches!(
        rejected(&commands).as_slice(),
        [RejectReason::CounterTooFarAhead { .. }]
    ));

    for name in [
        "a.jpg",
        "b.jpg",
        "c.jpg",
        "ok.jpg",
        "secret/key.txt",
        "d.jpg",
        "e.jpg",
    ] {
        assert!(planner.entry(&path(name)).is_none(), "{name} was stored");
    }

    // The refused batches were contiguous, so the peer's next batch is still accepted.
    let commands = planner.handle(
        at(2),
        batch(
            &world,
            &world.peer,
            3,
            vec![record(&world.peer, "f.jpg", Some(6), 1)],
        ),
    );
    assert_eq!(fetched(&commands), vec![("f.jpg".to_owned(), hash(6))]);
}

#[test]
fn epoch_change_pulls_before_rescan() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));

    let commands = planner.handle(at(10), Event::IndexReset { epoch: 2 });
    assert_eq!(
        commands,
        vec![Command::RequestBatches(BatchRequest {
            folder: FOLDER.to_owned(),
            // Only this device's own new epoch, so peers do not echo its batches.
            seen: BTreeMap::from([(
                world.local.public().fingerprint(),
                vec![AuthorProgress {
                    epoch: 2,
                    next_seq: 1
                }]
            )]),
        })],
        "the reset first asks for the whole cluster index"
    );
    assert!(planner.entry(&path("a.jpg")).is_none());

    // A scan while pulling is dropped; remote records are stored without touching the disk.
    let early = planner.handle(at(11), full_scan(vec![file("a.jpg", 1, 10)]));
    assert!(early.is_empty(), "{early:?}");
    let records = vec![
        record(&world.peer, "a.jpg", Some(1), 10),
        record(&world.peer, "b.jpg", Some(2), 10),
    ];
    let pulled = planner.handle(at(12), batch(&world, &world.peer, 1, records));
    assert!(pulled.is_empty(), "{pulled:?}");

    let commands = planner.handle(at(13), Event::PullDone { answered: 1 });
    assert_eq!(commands, vec![Command::Rescan(ScanScope::Full)]);

    // The rescan adopts the identical file and fetches the missing one; nothing is resent.
    let commands = planner.handle(at(14), full_scan(vec![file("a.jpg", 1, 10)]));
    assert_eq!(fetched(&commands), vec![("b.jpg".to_owned(), hash(2))]);
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");

    // New local records use the new epoch, from sequence 1.
    let commands = planner.handle(
        at(15),
        full_scan(vec![file("a.jpg", 1, 10), file("c.jpg", 3, 15)]),
    );
    let [Command::SendBatch(sent)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!((sent.epoch, sent.first_seq), (2, 1));
}

#[test]
fn tombstoned_local_file_goes_to_trash_not_resent() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("old.jpg", 1, 10)]));
    planner.handle(at(10), Event::IndexReset { epoch: 2 });
    // The cluster had this content, then deleted it.
    let had = record(&world.peer, "old.jpg", Some(1), 10);
    let deleted = edit(&world.peer, &had, None, 11, 11);
    planner.handle(at(11), batch(&world, &world.peer, 1, vec![had, deleted]));
    planner.handle(at(12), Event::PullDone { answered: 1 });

    let commands = planner.handle(
        at(13),
        full_scan(vec![file("old.jpg", 1, 10), file("new.jpg", 2, 12)]),
    );
    let trashed: Vec<_> = commands
        .iter()
        .filter_map(|command| match command {
            Command::MoveToTrash(plan) => Some(plan),
            _ => None,
        })
        .collect();
    assert_eq!(trashed.len(), 1, "{commands:?}");
    assert_eq!(trashed[0].path, path("old.jpg"));
    assert_eq!(trashed[0].old, OldFile::Trash);
    assert_eq!(
        trashed[0].expected,
        DiskState::File {
            content: Some(hash(1)),
            size: 10,
            mtime_ns: 10 * SECOND,
            exec: false,
        }
    );
    assert_eq!(sent_paths(&commands), vec![("new.jpg".to_owned(), false)]);

    // Once trashed, the next scan neither resends the file nor sends a delete of its own.
    planner.handle(
        at(14),
        Event::Applied {
            path: path("old.jpg"),
        },
    );
    let commands = planner.handle(at(15), full_scan(vec![file("new.jpg", 2, 12)]));
    assert!(commands.is_empty(), "{commands:?}");
}

#[test]
fn missing_marker_stops_folder() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    );

    let commands = planner.handle(at(1), Event::MarkerMissing);
    assert_eq!(
        commands,
        vec![Command::PauseFolder(PauseReason::MarkerMissing)]
    );

    // An empty folder now looks like every file was deleted; nothing may follow.
    assert!(planner.handle(at(2), full_scan(Vec::new())).is_empty());
    let records = vec![record(&world.peer, "c.jpg", Some(3), 10)];
    assert!(
        planner
            .handle(at(3), batch(&world, &world.peer, 1, records))
            .is_empty()
    );
    assert!(planner.handle(at(4), Event::GuardConfirmed).is_empty());
    assert!(
        planner
            .handle(at(5), Event::PullDone { answered: 1 })
            .is_empty()
    );
}

#[test]
fn guard_pause_holds_deletes_until_confirmed() {
    let world = World::new();
    let guard = GuardSettings {
        percent: 50,
        min_files: 2,
        window: Duration::from_secs(600),
    };
    let mut planner = world.planner_with(guard, Vec::new());
    let names = ["a.jpg", "b.jpg", "c.jpg", "d.jpg"];
    let all: Vec<_> = names.iter().map(|name| file(name, 1, 10)).collect();
    planner.handle(at(0), full_scan(all));

    // Three of four files vanish: over 50% and over 2 files.
    let commands = handle_and_judge(&mut planner, at(60), full_scan(vec![file("d.jpg", 1, 10)]));
    assert_eq!(
        commands,
        vec![Command::PauseFolder(PauseReason::DeleteGuard(
            DeleteSource::Local
        ))]
    );

    // Still held after another scan, and an incoming delete is held too.
    let again = planner.handle(at(62), full_scan(vec![file("d.jpg", 1, 10)]));
    assert!(again.is_empty(), "{again:?}");
    let mut tombstone = record(&world.peer, "d.jpg", None, 70);
    let local_device = DeviceShort::of(&world.local.public().fingerprint());
    let local_version = planner
        .entry(&path("d.jpg"))
        .unwrap()
        .record
        .version
        .clone();
    tombstone.version = local_version.merge(&tombstone.version);
    tombstone.content_version = tombstone.version.clone();
    assert!(tombstone.version.get(local_device) > 0);
    let incoming = planner.handle(at(62), batch(&world, &world.peer, 1, vec![tombstone]));
    assert!(incoming.is_empty(), "{incoming:?}");

    let commands = planner.handle(at(63), Event::GuardConfirmed);
    let mut sent = sent_paths(&commands);
    sent.sort();
    assert_eq!(
        sent,
        vec![
            ("a.jpg".to_owned(), true),
            ("b.jpg".to_owned(), true),
            ("c.jpg".to_owned(), true)
        ]
    );
    let trashed: Vec<_> = commands
        .iter()
        .filter_map(|command| match command {
            Command::MoveToTrash(plan) => Some(plan.path.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(trashed, vec!["d.jpg".to_owned()]);
    assert!(
        !commands
            .iter()
            .any(|c| matches!(c, Command::PauseFolder(_))),
        "confirmed deletes do not trip the guard again"
    );
}

/// Decision 62, under never-lose-content: after a reset, a local file at a path the cluster
/// deleted, with content the cluster never had, is an edit nobody saw. It leaves the path as
/// a conflict copy instead of going to trash.
#[test]
fn unseen_edit_at_a_tombstoned_path_becomes_a_conflict_copy() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("old.jpg", 1, 10)]));
    planner.handle(at(10), Event::IndexReset { epoch: 2 });
    let deleted = record(&world.peer, "old.jpg", None, 11);
    planner.handle(at(11), batch(&world, &world.peer, 1, vec![deleted]));
    planner.handle(at(12), Event::PullDone { answered: 1 });

    let commands = planner.handle(at(13), full_scan(vec![file("old.jpg", 7, 10)]));
    let [Command::MoveToTrash(plan)] = commands.as_slice() else {
        panic!("expected the move aside: {commands:?}");
    };
    let OldFile::ConflictCopy(copy) = &plan.old else {
        panic!("the unseen edit is kept: {plan:?}");
    };
    assert!(copy.as_str().starts_with("old.syncroh-conflict-"), "{copy}");
}
