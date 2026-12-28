// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Regression scenarios from the full deep review of milestone 1, each driven through
//! `Planner::handle`.

mod planner_support;

use planner_support::*;

fn names(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("f{index:03}.jpg")).collect()
}

fn files(names: &[String]) -> Vec<ScannedFile> {
    names.iter().map(|name| file(name, 1, 10)).collect()
}

fn restore(
    world: &World,
    config: PlannerConfig,
    spec: &EffectiveSpec,
    state: PlannerState,
) -> (Planner, Vec<Command>) {
    Planner::restore(config, world.local.clone(), spec, state)
}

fn deletes_sent(commands: &[Command]) -> usize {
    sent_paths(commands)
        .iter()
        .filter(|(_, deleted)| *deleted)
        .count()
}

const LOCAL_PAUSE: Command = Command::PauseFolder(PauseReason::DeleteGuard(DeleteSource::Local));

/// C1. 200 files; 80 deletes go out, then 80 more trip the guard. A restart must keep the
/// pause and the held deletes: the restored planner reports the pause again and the rescan
/// sends nothing until the user confirms.
#[test]
fn restart_keeps_the_guard_pause_and_its_held_deletes() {
    let world = World::new();
    let all = names(200);
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(files(&all)));
    let commands = handle_and_judge(&mut planner, at(60), full_scan(files(&all[80..])));
    assert_eq!(deletes_sent(&commands), 80);
    let commands = handle_and_judge(&mut planner, at(120), full_scan(files(&all[160..])));
    assert!(commands.contains(&LOCAL_PAUSE), "{commands:?}");
    assert_eq!(deletes_sent(&commands), 0);

    let spec = world.spec(Vec::new());
    let (mut restored, commands) = restore(&world, world.config(), &spec, planner.state());
    assert!(commands.contains(&LOCAL_PAUSE), "{commands:?}");
    assert!(commands.contains(&Command::Rescan(ScanScope::Full)));
    assert_eq!(restored.held_deletes().count(), 80);
    let commands = restored.handle(at(130), full_scan(files(&all[160..])));
    assert_eq!(deletes_sent(&commands), 0, "{commands:?}");

    // An incoming delete is still held as well.
    let base = restored.entry(&path(&all[199])).unwrap().record.clone();
    let tombstone = edit(&world.peer, &base, None, 140, 140);
    let commands = restored.handle(at(140), batch(&world, &world.peer, 1, vec![tombstone]));
    assert!(trashed(&commands).is_empty(), "{commands:?}");

    let commands = restored.handle(at(150), Event::GuardConfirmed);
    assert_eq!(deletes_sent(&commands), 80);
    assert_eq!(trashed(&commands), vec![all[199].clone()]);
}

/// C1. The deletes already counted in the guard's window survive a restart, so a mass delete
/// split across one still trips the guard.
#[test]
fn restart_keeps_the_guard_window() {
    let world = World::new();
    let all = names(200);
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(files(&all)));
    let commands = handle_and_judge(&mut planner, at(60), full_scan(files(&all[80..])));
    assert_eq!(deletes_sent(&commands), 80);

    let spec = world.spec(Vec::new());
    let (mut restored, commands) = restore(&world, world.config(), &spec, planner.state());
    assert!(!commands.contains(&LOCAL_PAUSE), "{commands:?}");
    restored.handle(at(70), full_scan(files(&all[80..])));
    let commands = handle_and_judge(&mut restored, at(120), full_scan(files(&all[160..])));
    assert!(commands.contains(&LOCAL_PAUSE), "{commands:?}");
    assert_eq!(deletes_sent(&commands), 0);
}

/// `peer` may only read `photos`.
fn peer_receive_only(world: &World) -> EffectiveSpec {
    let mut spec = world.spec(Vec::new());
    let folder = spec.folders.get_mut(FOLDER).unwrap();
    folder
        .receive_only
        .insert(world.peer.public().fingerprint());
    spec
}

/// C2. This device still runs a spec in which `peer` may not write, so it refuses `peer`'s
/// batches and steps past them. Once the spec that lets `peer` write arrives (after a restart
/// here), the planner rewinds `peer`'s progress and fetches the refused batches again.
#[test]
fn refused_batch_is_fetched_again_when_the_spec_allows_it() {
    let world = World::new();
    let old_spec = peer_receive_only(&world);
    let mut planner = Planner::new(world.config(), world.local.clone(), &old_spec);
    planner.handle(at(0), full_scan(Vec::new()));
    let a = record(&world.peer, "a.jpg", Some(1), 10);
    let b = record(&world.peer, "b.jpg", Some(2), 10);
    let first = batch(&world, &world.peer, 1, vec![a.clone()]);
    let second = batch(&world, &world.peer, 2, vec![b.clone()]);
    for event in [first.clone(), second.clone()] {
        let commands = planner.handle(at(1), event);
        assert!(
            reports(&commands).iter().any(|report| matches!(
                report,
                StatusEvent::BatchRejected {
                    reason: RejectReason::Unauthorized { .. },
                    ..
                }
            )),
            "{commands:?}"
        );
    }
    let peer = world.peer.public().fingerprint();
    let progress = |planner: &Planner| planner.batch_request().seen[&peer].clone();
    assert_eq!(
        progress(&planner),
        vec![AuthorProgress {
            epoch: 7,
            next_seq: 3
        }]
    );

    let (mut planner, _) = restore(&world, world.config(), &old_spec, planner.state());
    planner.handle(at(2), full_scan(Vec::new()));
    let commands = planner.handle(at(3), Event::SpecChanged(world.spec(Vec::new())));
    let rewound = vec![AuthorProgress {
        epoch: 7,
        next_seq: 1,
    }];
    assert_eq!(progress(&planner), rewound);
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::RequestBatches(request)
                if request.seen[&peer] == rewound)),
        "{commands:?}"
    );

    let mut fetches = fetched(&planner.handle(at(4), first));
    fetches.extend(fetched(&planner.handle(at(4), second)));
    assert_eq!(
        fetches,
        vec![("a.jpg".to_owned(), hash(1)), ("b.jpg".to_owned(), hash(2))]
    );
    // Nothing is left to fetch again on a later spec change.
    let commands = planner.handle(at(5), Event::SpecChanged(world.spec(Vec::new())));
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::RequestBatches(_))),
        "{commands:?}"
    );
}

/// After an index reset this device holds `y` with content 4; the cluster has 4 and then 1.
/// The pull is done and the first full scan is due.
fn reset_with_stale_copy(world: &World) -> Planner {
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("y", 4, 2)]));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    let old = record(&world.peer, "y", Some(4), 2);
    let new = edit(&world.peer, &old, Some(1), 26, 26);
    planner.handle(at(2), batch(world, &world.peer, 1, vec![old, new]));
    let commands = planner.handle(at(3), Event::PullDone { answered: 1 });
    assert!(commands.contains(&Command::Rescan(ScanScope::Full)));
    planner
}

/// C3. The first scan after a reset could not hash `y`. That ends the pull phase: a batch of
/// this device's own from a newer epoch now stops the folder as a clone, and a restart does
/// not pull again. `y` alone keeps the resync rules, across the restart too.
#[test]
fn unhashed_file_after_reset_ends_the_pull_phase() {
    let world = World::new();
    let mut planner = reset_with_stale_copy(&world);
    let unhashed = ScannedFile {
        content: None,
        ..file("y", 4, 2)
    };
    planner.handle(at(4), full_scan(vec![unhashed]));
    let state = planner.state();
    assert!(!state.resyncing);
    assert_eq!(state.resync_paths, vec![path("y")]);

    let spec = world.spec(Vec::new());
    let (mut restored, commands) = restore(&world, world.config(), &spec, state);
    assert_eq!(commands, vec![Command::Rescan(ScanScope::Full)]);
    let commands = restored.handle(at(5), full_scan(vec![file("y", 4, 2)]));
    assert!(
        sent_paths(&commands).is_empty(),
        "the stale copy must not be re-sent: {commands:?}"
    );
    assert_eq!(fetched(&commands), vec![("y".to_owned(), hash(1))]);

    let own = batch_in(
        &world,
        &world.local,
        9,
        1,
        vec![record(&world.local, "z.jpg", Some(3), 10)],
    );
    let commands = planner.handle(at(6), own);
    assert!(
        commands.contains(&Command::PauseFolder(PauseReason::ClonedIdentity)),
        "{commands:?}"
    );
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::RaiseEpoch { .. })),
        "{commands:?}"
    );
}

/// C4. After a reset the first scan cannot read `sub`, under which the cluster deleted `x`.
/// When `sub` becomes readable, the local `x` goes to trash (decision 62) instead of being
/// published again over the tombstone.
#[test]
fn path_under_an_unknown_subtree_keeps_the_resync_rules() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("sub/x", 4, 2)]));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    let live = record(&world.peer, "sub/x", Some(4), 2);
    let deleted = edit(&world.peer, &live, None, 20, 20);
    planner.handle(at(2), batch(&world, &world.peer, 1, vec![live, deleted]));
    planner.handle(at(3), Event::PullDone { answered: 1 });
    let commands = planner.handle(
        at(4),
        Event::Scanned(ScanResult {
            scope: ScanScope::Full,
            found: Vec::new(),
            unknown: vec![path("sub")],
            started: None,
        }),
    );
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");

    let commands = planner.handle(at(5), scan_of(&["sub"], vec![file("sub/x", 4, 2)]));
    assert!(
        !sent_paths(&commands).contains(&("sub/x".to_owned(), false)),
        "republished over the tombstone: {commands:?}"
    );
    assert_eq!(trashed(&commands), vec!["sub/x".to_owned()]);
}

/// C8. A receive-only device on a case-insensitive disk holds its user's `B.txt`, which it
/// may not send. The cluster's `b.txt` cannot exist beside it, so it is skipped and reported
/// instead of being fetched and refused by storage.
#[test]
fn refused_local_file_counts_in_the_name_check() {
    let world = World::new();
    let config = PlannerConfig {
        target: Target {
            case_insensitive: true,
            windows_names: false,
            ..Target::default()
        },
        ..world.config()
    };
    let mut planner = world.build(config, Arc::new(key(4, "device")));
    let commands = planner.handle(at(0), full_scan(vec![file("B.txt", 1, 10)]));
    assert!(
        commands.contains(&Command::Report(StatusEvent::LocalChangeNotAllowed {
            path: path("B.txt")
        })),
        "{commands:?}"
    );
    let remote = record(&world.peer, "b.txt", Some(2), 10);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![remote]));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert!(
        commands.contains(&Command::Report(StatusEvent::NameSkipped {
            path: path("b.txt"),
            reason: InvalidReason::CaseClash,
        })),
        "{commands:?}"
    );
}

/// C10. A spec whose Cedar file does not parse is accepted by the log, so a planner must
/// still start from it: it denies everything and reports why, on its first event, or among
/// the commands `restore` returns.
#[test]
fn invalid_policy_denies_everything_instead_of_failing() {
    let world = World::new();
    let broken = world.spec(vec![PolicyFile {
        name: "broken.cedar".to_owned(),
        source: "forbid (principal, action, resource)\n".to_owned(),
    }]);
    let unavailable = |commands: &[Command]| {
        commands.iter().any(|command| {
            matches!(
                command,
                Command::Report(StatusEvent::PolicyUnavailable { .. })
            )
        })
    };
    let mut planner = Planner::new(world.config(), world.local.clone(), &broken);
    let commands = planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    assert!(unavailable(&commands), "{commands:?}");
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    let remote = record(&world.peer, "b.jpg", Some(2), 10);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![remote]));
    assert!(
        reports(&commands).contains(&&StatusEvent::BatchRejected {
            author: world.peer.public().fingerprint(),
            reason: RejectReason::NoPolicy,
        }),
        "{commands:?}"
    );
    let commands = planner.handle(at(2), full_scan(vec![file("a.jpg", 1, 10)]));
    assert!(!unavailable(&commands), "reported once: {commands:?}");

    let (_, commands) = restore(&world, world.config(), &broken, planner.state());
    assert!(unavailable(&commands), "{commands:?}");
}

/// C12. `peer` publishes `y` twice; the first content is gone before this device fetched it.
/// The newer record does not wait behind that fetch: it is fetched at once, the old fetch is
/// cancelled, and blocks of the old content arriving late change nothing.
#[test]
fn newer_record_replaces_a_fetch_that_has_not_landed() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let first = record(&world.peer, "y", Some(1), 1);
    let second = edit(&world.peer, &first, Some(2), 2, 2);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![first]));
    let commands = planner.handle(at(2), batch(&world, &world.peer, 2, vec![second]));
    assert_eq!(fetched(&commands), vec![("y".to_owned(), hash(2))]);
    assert!(commands.contains(&Command::CancelFetch { content: hash(1) }));

    let late = planner.handle(at(3), Event::BlocksReady { content: hash(1) });
    assert!(replaces(&late).is_empty(), "{late:?}");
    let commands = planner.handle(at(4), Event::BlocksReady { content: hash(2) });
    assert_eq!(replaces(&commands).len(), 1);
    planner.handle(at(5), Event::Applied { path: path("y") });
    let entry = planner.entry(&path("y")).unwrap();
    assert_eq!(entry.record.content, Some(hash(2)));
}

/// C12. A fetch for `y` has not landed when this device's user saves their own `y`. The scan
/// records the user's file instead of skipping a path whose step is only fetching.
#[test]
fn scan_records_a_user_edit_at_a_path_still_fetching() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let remote = record(&world.peer, "y", Some(1), 1);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![remote]));
    assert_eq!(fetched(&commands), vec![("y".to_owned(), hash(1))]);
    let commands = planner.handle(at(2), scan_of(&["y"], vec![file("y", 9, 2)]));
    let Some(Command::SendBatch(local)) = commands.first() else {
        panic!("the user's file was not recorded: {commands:?}");
    };
    assert_eq!(local.records[0].content, Some(hash(9)));
    // The remote record then meets it as a conflict; the user's newer file keeps the path.
    let copies = fetched(&commands);
    assert_eq!(copies.len(), 1, "{commands:?}");
    assert!(copies[0].0.starts_with("y.syncroh-conflict-"));
    assert_eq!(
        planner.entry(&path("y")).unwrap().record.content,
        Some(hash(9))
    );
    // A fetch whose disk did not change keeps going.
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let remote = record(&world.peer, "y", Some(1), 1);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![remote]));
    let commands = planner.handle(at(2), scan_of(&["y"], Vec::new()));
    assert!(commands.is_empty(), "{commands:?}");
    let commands = planner.handle(at(3), Event::BlocksReady { content: hash(1) });
    assert_eq!(replaces(&commands).len(), 1);
}

/// Found by `sim_converges` with the new spec operations: peers that refused `peer`'s first
/// batch never stored it, so every answer to a request holds the same gap. Asking again on
/// each answer never stopped; a gap now asks once per place, until the author's progress
/// moves.
#[test]
fn repeated_gap_asks_peers_once() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let later = || {
        batch(
            &world,
            &world.peer,
            2,
            vec![record(&world.peer, "b.jpg", Some(2), 10)],
        )
    };
    let asks = |commands: &[Command]| {
        commands
            .iter()
            .filter(|command| matches!(command, Command::RequestBatches(_)))
            .count()
    };
    assert_eq!(asks(&planner.handle(at(1), later())), 1);
    assert_eq!(asks(&planner.handle(at(2), later())), 0);
    let first = batch(
        &world,
        &world.peer,
        1,
        vec![record(&world.peer, "a.jpg", Some(1), 10)],
    );
    planner.handle(at(3), first);
    let gap = batch(
        &world,
        &world.peer,
        4,
        vec![record(&world.peer, "c.jpg", Some(3), 10)],
    );
    assert_eq!(
        asks(&planner.handle(at(4), gap)),
        1,
        "a new place asks again"
    );
}

/// Decision 68 across a restart. Before its first scan this device stores `peer`'s `a.txt` as a
/// placeholder awaiting the scan; `desk`'s concurrent version then waits unmerged. The saved
/// state keeps it with the pending records, and the restored planner's scan merges it against
/// the file on disk, keeping both versions.
#[test]
fn held_record_is_reported_and_survives_restart() {
    let world = World::new();
    let mut planner = world.planner();
    let theirs = record(&world.peer, "a.txt", Some(1), 10);
    let concurrent = record(&world.desk, "a.txt", Some(2), 20);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![theirs]));
    planner.handle(at(2), batch(&world, &world.desk, 1, vec![concurrent]));
    let waiting: Vec<_> = planner.waiting_scan().cloned().collect();
    assert_eq!(waiting, vec![path("a.txt")]);

    let spec = world.spec(Vec::new());
    let (mut restored, commands) = restore(&world, world.config(), &spec, planner.state());
    assert!(commands.contains(&Command::Rescan(ScanScope::Full)));

    let commands = restored.handle(at(3), full_scan(vec![file("a.txt", 1, 10)]));
    assert_eq!(restored.waiting_scan().count(), 0);
    let fetches = fetched(&commands);
    assert!(
        fetches.iter().any(|(_, content)| *content == hash(2)),
        "desk's version is fetched, so both versions are kept: {commands:?}"
    );
}
