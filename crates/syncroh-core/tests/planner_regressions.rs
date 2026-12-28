// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Regression scenarios from the task 7 review, each driven through `Planner::handle`.

mod planner_support;

use planner_support::*;

fn current(planner: &Planner, name: &str) -> FileRecord {
    planner.entry(&path(name)).unwrap().record.clone()
}

fn small_guard() -> GuardSettings {
    GuardSettings {
        percent: 50,
        min_files: 1,
        window: Duration::from_secs(600),
    }
}

fn receive_only(world: &World, guard: GuardSettings) -> Planner {
    let config = PlannerConfig {
        guard,
        ..world.config()
    };
    world.build(config, Arc::new(key(4, "device")))
}

fn paused(commands: &[Command]) -> bool {
    commands
        .iter()
        .any(|command| matches!(command, Command::PauseFolder(_)))
}

#[test]
fn second_update_waits_for_the_step_in_flight() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x.jpg", 1, 10)]));
    let r1 = edit(&world.peer, &current(&planner, "x.jpg"), Some(2), 20, 1);
    let r2 = edit(&world.peer, &r1, Some(3), 30, 2);

    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![r1]));
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(2))]);
    assert_eq!(
        replaces(&planner.handle(at(2), Event::BlocksReady { content: hash(2) })).len(),
        1
    );
    // The replace is in flight now, so the newer record waits for it.
    let commands = planner.handle(at(3), batch(&world, &world.peer, 2, vec![r2]));
    assert!(commands.is_empty(), "{commands:?}");

    let commands = planner.handle(
        at(4),
        Event::Applied {
            path: path("x.jpg"),
        },
    );
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(3))]);
    assert_eq!(current(&planner, "x.jpg").content, Some(hash(2)));
    let commands = planner.handle(at(5), Event::BlocksReady { content: hash(3) });
    assert_eq!(replaces(&commands)[0].expected, file_state(2, 20));

    // The second replace fails with the disk unchanged: report it, never re-sign R1.
    let commands = planner.handle(
        at(6),
        Event::ApplyFailed {
            path: path("x.jpg"),
        },
    );
    assert_eq!(
        commands,
        vec![Command::Rescan(ScanScope::Paths(vec![path("x.jpg")]))]
    );
    let commands = planner.handle(at(7), scan_of(&["x.jpg"], vec![file("x.jpg", 2, 20)]));
    assert_eq!(
        commands,
        vec![Command::Report(StatusEvent::ApplyStuck {
            path: path("x.jpg")
        })]
    );
    // A full scan retries the parked step (it may succeed now).
    let commands = planner.handle(at(8), full_scan(vec![file("x.jpg", 2, 20)]));
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(3))]);
}

#[test]
fn later_concurrent_record_merges_against_the_pending_one() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x.jpg", 1, 10)]));
    let base = current(&planner, "x.jpg");
    let winner = edit(&world.peer, &base, Some(2), 300, 1);
    let loser = edit(&world.desk, &base, Some(3), 100, 1);

    planner.handle(at(1), batch(&world, &world.peer, 1, vec![winner]));
    assert!(
        planner
            .handle(at(2), batch(&world, &world.desk, 1, vec![loser]))
            .is_empty()
    );
    planner.handle(at(3), Event::BlocksReady { content: hash(2) });
    let commands = planner.handle(
        at(4),
        Event::Applied {
            path: path("x.jpg"),
        },
    );

    let fetches = fetched(&commands);
    assert_eq!(fetches.len(), 1, "{commands:?}");
    assert!(fetches[0].0.starts_with("x.syncroh-conflict-"));
    assert_eq!(fetches[0].1, hash(3));
    assert_eq!(current(&planner, "x.jpg").content, Some(hash(2)));
}

#[test]
fn receive_only_seeded_identical_file_merges() {
    let world = World::new();
    let mut planner = receive_only(&world, GuardSettings::default());
    let commands = planner.handle(at(0), full_scan(vec![file("x.jpg", 1, 10)]));
    assert_eq!(
        commands,
        vec![Command::Report(StatusEvent::LocalChangeNotAllowed {
            path: path("x.jpg")
        })]
    );
    assert!(
        planner
            .handle(at(1), full_scan(vec![file("x.jpg", 1, 10)]))
            .is_empty()
    );

    let remote = record(&world.peer, "x.jpg", Some(1), 10);
    let commands = planner.handle(at(2), batch(&world, &world.peer, 1, vec![remote]));
    assert!(commands.is_empty(), "{commands:?}");
    assert_eq!(current(&planner, "x.jpg").content, Some(hash(1)));
    assert!(
        planner
            .handle(at(3), full_scan(vec![file("x.jpg", 1, 10)]))
            .is_empty()
    );
}

#[test]
fn receive_only_local_edit_is_kept_as_copy_when_remote_updates() {
    let world = World::new();
    let mut planner = receive_only(&world, GuardSettings::default());
    let r0 = record(&world.peer, "x.jpg", Some(1), 10);
    planner.handle(at(0), batch(&world, &world.peer, 1, vec![r0.clone()]));
    assert!(
        planner
            .handle(at(1), full_scan(vec![file("x.jpg", 1, 10)]))
            .is_empty()
    );

    let commands = planner.handle(at(2), full_scan(vec![file("x.jpg", 5, 50)]));
    assert_eq!(reports(&commands).len(), 1, "{commands:?}");
    assert!(
        planner
            .handle(at(3), full_scan(vec![file("x.jpg", 5, 50)]))
            .is_empty()
    );

    let r1 = edit(&world.peer, &r0, Some(2), 60, 1);
    planner.handle(at(4), batch(&world, &world.peer, 2, vec![r1]));
    let commands = planner.handle(at(5), Event::BlocksReady { content: hash(2) });
    let plan = replaces(&commands)[0];
    assert_eq!(plan.expected, file_state(5, 50));
    let OldFile::ConflictCopy(copy) = &plan.old else {
        panic!("{plan:?}");
    };
    assert!(copy.as_str().starts_with("x.syncroh-conflict-"));
}

#[test]
fn receive_only_denied_delete_is_not_counted_by_the_guard() {
    let world = World::new();
    let mut planner = receive_only(&world, small_guard());
    let names = ["a.jpg", "b.jpg", "c.jpg"];
    let records = names
        .iter()
        .map(|name| record(&world.peer, name, Some(1), 10))
        .collect();
    planner.handle(at(0), batch(&world, &world.peer, 1, records));
    let all = names.iter().map(|name| file(name, 1, 10)).collect();
    planner.handle(at(1), full_scan(all));

    let commands = planner.handle(at(2), full_scan(Vec::new()));
    assert_eq!(reports(&commands).len(), 3, "{commands:?}");
    assert!(!paused(&commands));
    assert!(planner.handle(at(3), full_scan(Vec::new())).is_empty());
}

#[test]
fn remote_edit_of_a_held_delete_expects_absent_and_drops_the_hold() {
    let world = World::new();
    let guard = GuardSettings {
        min_files: 2,
        ..small_guard()
    };
    let mut planner = world.planner_with(guard, Vec::new());
    let names = ["a.jpg", "b.jpg", "c.jpg", "d.jpg"];
    planner.handle(
        at(0),
        full_scan(names.iter().map(|name| file(name, 1, 10)).collect()),
    );
    assert!(paused(&handle_and_judge(
        &mut planner,
        at(1),
        full_scan(vec![file("d.jpg", 1, 10)])
    )));

    let remote = edit(&world.peer, &current(&planner, "a.jpg"), Some(7), 100, 1);
    planner.handle(at(4), batch(&world, &world.peer, 1, vec![remote]));
    let commands = planner.handle(at(5), Event::BlocksReady { content: hash(7) });
    assert_eq!(replaces(&commands)[0].expected, DiskState::Absent);
    planner.handle(
        at(6),
        Event::Applied {
            path: path("a.jpg"),
        },
    );

    let commands = planner.handle(at(7), Event::GuardConfirmed);
    let mut sent = sent_paths(&commands);
    sent.sort();
    assert_eq!(
        sent,
        vec![("b.jpg".to_owned(), true), ("c.jpg".to_owned(), true)]
    );
}

/// A parked step waits through path rescans, is reported once, and is retried by a newer
/// record (which replaces the one that failed) or by a full scan.
#[test]
fn failed_step_is_retried_by_a_new_record_or_a_full_scan() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x.jpg", 1, 10)]));
    let r1 = edit(&world.peer, &current(&planner, "x.jpg"), Some(2), 20, 1);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![r1.clone()]));
    planner.handle(at(2), Event::BlocksReady { content: hash(2) });
    let failed = || Event::ApplyFailed {
        path: path("x.jpg"),
    };
    planner.handle(at(3), failed());
    let stuck = planner.handle(at(4), scan_of(&["x.jpg"], vec![file("x.jpg", 1, 10)]));
    assert_eq!(reports(&stuck).len(), 1);
    assert!(
        planner
            .handle(at(5), scan_of(&["x.jpg"], vec![file("x.jpg", 1, 10)]))
            .is_empty()
    );

    let r2 = edit(&world.peer, &r1, Some(3), 30, 2);
    let commands = planner.handle(at(6), batch(&world, &world.peer, 2, vec![r2]));
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(3))]);

    planner.handle(at(7), failed());
    let again = planner.handle(at(8), scan_of(&["x.jpg"], vec![file("x.jpg", 1, 10)]));
    assert!(again.is_empty(), "reported once: {again:?}");
    let commands = planner.handle(at(9), full_scan(vec![file("x.jpg", 1, 10)]));
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(3))]);
}

#[test]
fn resync_trash_is_tracked_and_counted_as_incoming() {
    let world = World::new();
    let mut planner = world.planner_with(small_guard(), Vec::new());
    let old = || vec![file("old1.jpg", 1, 10), file("old2.jpg", 2, 10)];
    planner.handle(at(0), full_scan(old()));
    planner.handle(at(10), Event::IndexReset { epoch: 2 });
    let tombstones = vec![
        record(&world.peer, "old1.jpg", None, 11),
        record(&world.peer, "old2.jpg", None, 11),
    ];
    planner.handle(at(11), batch(&world, &world.peer, 1, tombstones));
    planner.handle(at(12), Event::PullDone { answered: 1 });

    let commands = planner.handle(at(13), full_scan(old()));
    assert_eq!(
        commands,
        vec![Command::PauseFolder(PauseReason::DeleteGuard(
            DeleteSource::Incoming
        ))]
    );
    let commands = planner.handle(at(14), Event::GuardConfirmed);
    assert_eq!(
        trashed(&commands),
        vec!["old1.jpg".to_owned(), "old2.jpg".to_owned()]
    );
    // A scan before the moves finish resends nothing.
    assert!(planner.handle(at(15), full_scan(old())).is_empty());
}

#[test]
fn directory_tombstone_waits_for_its_children() {
    let world = World::new();
    let mut planner = world.planner();
    let tree = vec![
        dir("album", 10),
        file("album/a.jpg", 1, 10),
        file("album/b.jpg", 2, 10),
    ];
    planner.handle(at(0), full_scan(tree));
    let gone =
        |planner: &Planner, name: &str| edit(&world.peer, &current(planner, name), None, 20, 1);
    let first = vec![gone(&planner, "album"), gone(&planner, "album/a.jpg")];
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, first));
    assert_eq!(trashed(&commands), vec!["album/a.jpg".to_owned()]);
    let commands = planner.handle(
        at(2),
        Event::Applied {
            path: path("album/a.jpg"),
        },
    );
    assert!(trashed(&commands).is_empty(), "b.jpg is still live");

    let last = gone(&planner, "album/b.jpg");
    let commands = planner.handle(at(3), batch(&world, &world.peer, 3, vec![last]));
    assert_eq!(trashed(&commands), vec!["album/b.jpg".to_owned()]);
    let commands = planner.handle(
        at(4),
        Event::Applied {
            path: path("album/b.jpg"),
        },
    );
    let [Command::MoveToTrash(plan)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(
        (plan.path.as_str(), &plan.expected),
        ("album", &DiskState::Dir)
    );
}

#[test]
fn unrepresentable_name_over_a_tombstone_is_skipped() {
    let world = World::new();
    let config = PlannerConfig {
        target: Target {
            case_insensitive: true,
            windows_names: true,
            ..Target::default()
        },
        ..world.config()
    };
    let mut planner = world.build(config, world.local.clone());
    planner.handle(at(0), full_scan(vec![file("a.txt", 1, 10)]));
    let tombstones = vec![
        record(&world.peer, "CON", None, 10),
        record(&world.peer, "A.txt", None, 10),
    ];
    planner.handle(at(1), batch(&world, &world.peer, 1, tombstones.clone()));

    let live = tombstones
        .iter()
        .map(|tombstone| edit(&world.peer, tombstone, Some(5), 20, 1))
        .collect();
    let commands = planner.handle(at(2), batch(&world, &world.peer, 3, live));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    let skipped: Vec<_> = reports(&commands)
        .into_iter()
        .filter_map(|event| match event {
            StatusEvent::NameSkipped { path, reason } => Some((path.to_string(), *reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        skipped,
        vec![
            ("CON".to_owned(), InvalidReason::WindowsName),
            ("A.txt".to_owned(), InvalidReason::CaseClash)
        ]
    );
}

#[test]
fn set_metadata_is_tracked_until_applied() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x.sh", 1, 10)]));
    let base = current(&planner, "x.sh");
    let mut version = base.version.clone();
    version
        .bump(DeviceShort::of(&world.peer.public().fingerprint()), T0 + 1)
        .unwrap();
    let executable = FileRecord {
        exec: true,
        mode_version: version.clone(),
        version,
        modified_by: DeviceShort::of(&world.peer.public().fingerprint()),
        ..base
    };
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![executable]));
    assert!(matches!(commands.as_slice(), [Command::SetMetadata(plan)] if plan.exec));

    // An early scan still sees the old mode and must not send it back.
    assert!(
        planner
            .handle(at(2), full_scan(vec![file("x.sh", 1, 10)]))
            .is_empty()
    );
    planner.handle(at(3), Event::Applied { path: path("x.sh") });
    assert!(current(&planner, "x.sh").exec);
    let applied = ScannedFile {
        exec: true,
        ..file("x.sh", 1, 10)
    };
    assert!(planner.handle(at(4), full_scan(vec![applied])).is_empty());
}

/// An author's older epoch is merged like the current one (a peer may hear the newer epoch
/// first), and never moves the newer epoch's progress back.
#[test]
fn old_epoch_batch_merges_without_moving_progress() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let a = record(&world.peer, "a.jpg", Some(1), 10);
    planner.handle(at(1), batch_in(&world, &world.peer, 7, 1, vec![a.clone()]));
    let b = record(&world.peer, "b.jpg", Some(2), 10);
    planner.handle(at(2), batch_in(&world, &world.peer, 8, 1, vec![b]));

    let older = edit(&world.peer, &a, Some(3), 20, 1);
    let commands = planner.handle(at(3), batch_in(&world, &world.peer, 7, 2, vec![older]));
    assert!(reports(&commands).is_empty(), "{commands:?}");
    let c = record(&world.peer, "c.jpg", Some(4), 10);
    let commands = planner.handle(at(4), batch_in(&world, &world.peer, 8, 2, vec![c]));
    assert_eq!(fetched(&commands), vec![("c.jpg".to_owned(), hash(4))]);
    let seen = &planner.batch_request().seen[&world.peer.public().fingerprint()];
    let epochs: Vec<(u64, u64)> = seen.iter().map(|p| (p.epoch, p.next_seq)).collect();
    assert_eq!(epochs, vec![(7, 3), (8, 3)]);
}

#[test]
fn resync_keeps_the_cluster_version_and_copies_the_local_one() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x.jpg", 1, 500)]));
    planner.handle(at(10), Event::IndexReset { epoch: 2 });
    let cluster = record(&world.peer, "x.jpg", Some(2), 10);
    planner.handle(at(11), batch(&world, &world.peer, 1, vec![cluster]));
    planner.handle(at(12), Event::PullDone { answered: 1 });

    let commands = planner.handle(at(13), full_scan(vec![file("x.jpg", 1, 500)]));
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(2))]);
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    let commands = planner.handle(at(14), Event::BlocksReady { content: hash(2) });
    let plan = replaces(&commands)[0];
    assert_eq!(plan.record.content, Some(hash(2)));
    assert_eq!(plan.expected, file_state(1, 500));
    assert!(matches!(&plan.old, OldFile::ConflictCopy(copy)
        if copy.as_str().starts_with("x.syncroh-conflict-19700101-000820-")));
}

#[test]
fn failed_signing_stores_nothing() {
    let world = World::new();
    let mut state = world.planner().state();
    state.next_seq = u64::MAX;
    let (mut planner, _) = Planner::restore(
        world.config(),
        world.local.clone(),
        &world.spec(Vec::new()),
        state,
    );
    let commands = planner.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    );
    assert!(sent_paths(&commands).is_empty());
    assert!(matches!(
        reports(&commands).as_slice(),
        [StatusEvent::SigningFailed { .. }]
    ));
    assert!(planner.entry(&path("a.jpg")).is_none());
    assert_eq!(planner.state().next_seq, u64::MAX);
}

#[test]
fn mtime_within_tolerance_is_unchanged() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x.jpg", 1, 10)]));
    assert!(
        planner
            .handle(at(1), full_scan(vec![file("x.jpg", 1, 11)]))
            .is_empty()
    );
    let commands = planner.handle(at(2), full_scan(vec![file("x.jpg", 1, 15)]));
    assert_eq!(sent_paths(&commands), vec![("x.jpg".to_owned(), false)]);
}

#[test]
fn counter_bound_checks_every_vector_entry() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let mut ahead = record(&world.peer, "a.jpg", Some(1), 10);
    ahead
        .version
        .bump(DeviceShort(12_345), u64::MAX - 1)
        .unwrap();
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![ahead]));
    assert!(matches!(
        reports(&commands).as_slice(),
        [StatusEvent::BatchRejected {
            reason: RejectReason::CounterTooFarAhead { .. },
            ..
        }]
    ));
}

#[test]
fn unignore_rescans_and_pulls_without_deleting() {
    let world = World::new();
    let config = PlannerConfig {
        target: Target {
            case_insensitive: false,
            windows_names: true,
            ..Target::default()
        },
        is_ignored: IgnoreMatcher::new(|_, _| true),
        ..world.config()
    };
    let mut planner = world.build(config, world.local.clone());
    planner.handle(at(0), full_scan(Vec::new()));
    let records = vec![
        record(&world.peer, "CON", Some(1), 10),
        record(&world.peer, "x.jpg", Some(2), 10),
    ];
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, records));
    assert!(commands.is_empty(), "{commands:?}");

    let commands = planner.handle(at(2), Event::IgnoreChanged(IgnoreMatcher::none()));
    assert_eq!(
        commands,
        vec![Command::Rescan(ScanScope::Paths(vec![
            path("CON"),
            path("x.jpg")
        ]))]
    );
    let commands = planner.handle(at(3), scan_of(&["CON", "x.jpg"], Vec::new()));
    assert_eq!(fetched(&commands), vec![("x.jpg".to_owned(), hash(2))]);
    assert!(sent_paths(&commands).is_empty());
    assert!(matches!(
        reports(&commands).as_slice(),
        [StatusEvent::NameSkipped {
            reason: InvalidReason::WindowsName,
            ..
        }]
    ));
}

#[test]
fn state_roundtrip_restores_and_rescans() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    );
    let c = record(&world.peer, "c.jpg", Some(3), 10);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![c]));

    let state = planner.state();
    let bytes = postcard::to_allocvec(&state).unwrap();
    let decoded: PlannerState = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, state);
    let (mut restored, commands) = Planner::restore(
        world.config(),
        world.local.clone(),
        &world.spec(Vec::new()),
        decoded,
    );
    assert_eq!(commands, vec![Command::Rescan(ScanScope::Full)]);
    assert_eq!(restored.batch_request(), planner.batch_request());

    // The fetch in flight before the restart is planned again after the rescan.
    let commands = restored.handle(
        at(2),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    );
    assert_eq!(fetched(&commands), vec![("c.jpg".to_owned(), hash(3))]);
    let commands = restored.handle(
        at(3),
        full_scan(vec![
            file("a.jpg", 1, 10),
            file("b.jpg", 2, 10),
            file("d.jpg", 4, 10),
        ]),
    );
    let [Command::SendBatch(sent)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(sent.first_seq, 3);
}
