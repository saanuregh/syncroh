// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Conflict copies and the resolutions that wait for them, from the losses the corrected
//! `sim_never_loses_content` check found during the full deep review of milestone 1.

mod planner_support;

use planner_support::*;

/// Found by the corrected `sim_never_loses_content` (C7). This device keeps its own `b.jpg`
/// against `desk`'s concurrent, older edit, and fetches `desk`'s version as a conflict copy.
/// The resolution goes out only once that copy is here: `desk` replaces its file when it
/// takes the resolution, and then no device serves the losing content.
#[test]
fn resolution_waits_for_the_remote_losers_copy() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("b.jpg", 2, 20)]));
    let theirs = record(&world.desk, "b.jpg", Some(3), 10);
    let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![theirs]));
    let copies = fetched(&commands);
    assert_eq!(copies.len(), 1, "{commands:?}");
    let (copy, content) = copies[0].clone();
    assert!(copy.starts_with("b.syncroh-conflict-"), "{copy}");
    assert_eq!(content, hash(3));
    assert!(
        sent_paths(&commands).is_empty(),
        "published early: {commands:?}"
    );

    let commands = planner.handle(at(2), Event::BlocksReady { content: hash(3) });
    assert_eq!(replaces(&commands).len(), 1);
    assert!(
        sent_paths(&commands).is_empty(),
        "published early: {commands:?}"
    );
    let commands = planner.handle(at(3), Event::Applied { path: path(&copy) });
    assert_eq!(
        sent_paths(&commands),
        vec![("b.jpg".to_owned(), false)],
        "{commands:?}"
    );
    let desk = DeviceShort::of(&world.desk.public().fingerprint());
    let Some(Command::SendBatch(resolution)) = commands.first() else {
        panic!("{commands:?}");
    };
    assert!(resolution.records[0].version.get(desk) > 0);
    assert_eq!(resolution.records[0].content, Some(hash(2)));
}

/// Simulator `sim_never_loses_content`, seed 77 at 16384 cases: two remote losers at one
/// path. This device keeps its own `b.jpg` against `desk`'s and `peer`'s concurrent, older
/// edits and fetches both as conflict copies. The resolution waits for both copies: once out,
/// the other devices replace their versions, and a copy that had not landed would have no
/// source left.
#[test]
fn resolution_waits_for_every_remote_losers_copy() {
    for desk_first in [true, false] {
        let world = World::new();
        let mut planner = world.planner();
        planner.handle(at(0), full_scan(vec![file("b.jpg", 2, 20)]));
        let desks = record(&world.desk, "b.jpg", Some(3), 10);
        let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![desks]));
        let desk_copy = fetched(&commands);
        let peers = record(&world.peer, "b.jpg", Some(4), 5);
        let commands = planner.handle(at(2), batch(&world, &world.peer, 1, vec![peers]));
        let peer_copy = fetched(&commands);
        assert_eq!((desk_copy.len(), peer_copy.len()), (1, 1), "{commands:?}");
        let order = if desk_first {
            [desk_copy[0].clone(), peer_copy[0].clone()]
        } else {
            [peer_copy[0].clone(), desk_copy[0].clone()]
        };

        let mut sent = Vec::new();
        for (step, (copy, content)) in order.into_iter().enumerate() {
            let commands = planner.handle(at(3), Event::BlocksReady { content });
            assert_eq!(replaces(&commands).len(), 1, "{commands:?}");
            let commands = planner.handle(at(4), Event::Applied { path: path(&copy) });
            if step == 0 {
                assert!(
                    sent_paths(&commands).is_empty(),
                    "desk first {desk_first}: published before the second copy: {commands:?}"
                );
            }
            sent.extend(sent_paths(&commands));
        }
        assert_eq!(
            sent,
            vec![("b.jpg".to_owned(), false)],
            "desk first {desk_first}"
        );
    }
}

/// Found by the corrected `sim_never_loses_content` (C7). This device published `x` and then
/// lost its index; meanwhile `peer` made a concurrent `x` that won, and published the
/// resolution, but could not fetch this device's losing version for the copy. After the
/// reset this device knows its version from the pull, yet no user replaced it: it lost a
/// conflict, so it is kept as a conflict copy instead of going to trash (decision 62).
#[test]
fn reset_keeps_a_conflict_loser_as_a_copy() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x", 1, 1)]));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    let mine = record(&world.local, "x", Some(1), 1);
    let theirs = record(&world.peer, "x", Some(2), 6);
    let mut version = mine.version.merge(&theirs.version);
    version
        .bump(DeviceShort::of(&world.peer.public().fingerprint()), T0 + 10)
        .unwrap();
    let resolution = FileRecord {
        version,
        content_version: mine.content_version.merge(&theirs.content_version),
        mode_version: mine.mode_version.merge(&theirs.mode_version),
        ..theirs.clone()
    };
    planner.handle(at(2), batch_in(&world, &world.local, 1, 1, vec![mine]));
    planner.handle(
        at(2),
        batch(&world, &world.peer, 1, vec![theirs, resolution]),
    );
    planner.handle(at(3), Event::PullDone { answered: 1 });
    let commands = planner.handle(at(4), full_scan(vec![file("x", 1, 1)]));
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    assert_eq!(fetched(&commands), vec![("x".to_owned(), hash(2))]);
    let commands = planner.handle(at(5), Event::BlocksReady { content: hash(2) });
    let [plan] = replaces(&commands)[..] else {
        panic!("{commands:?}");
    };
    assert!(
        matches!(&plan.old, OldFile::ConflictCopy(copy) if copy.as_str().starts_with("x.syncroh-conflict-")),
        "{plan:?}"
    );
}

/// Found by the corrected `sim_never_loses_content` (C7). The remote loser's content is gone
/// from every device, so its copy fetch fails: the resolution goes out anyway, or no device
/// would ever settle the conflict.
#[test]
fn copy_of_content_gone_everywhere_releases_the_resolution() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("b.jpg", 2, 20)]));
    let theirs = record(&world.desk, "b.jpg", Some(3), 10);
    let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![theirs]));
    let (copy, _) = fetched(&commands)[0].clone();
    assert!(
        sent_paths(&commands).is_empty(),
        "published early: {commands:?}"
    );
    let commands = planner.handle(at(2), Event::ApplyFailed { path: path(&copy) });
    assert_eq!(
        sent_paths(&commands),
        vec![("b.jpg".to_owned(), false)],
        "{commands:?}"
    );
}

/// Found by `sim_vectors_monotonic` after resolutions started waiting for their copies. While
/// the copy is fetched, `desk` edits on top of both versions and this device starts replacing
/// `b.jpg` with that edit. The copy then lands: the waiting resolution must not go out, or
/// the index would move from it to the concurrent edit without merging.
#[test]
fn waiting_resolution_is_dropped_when_a_newer_step_runs() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("b.jpg", 2, 20)]));
    let mine = planner.entry(&path("b.jpg")).unwrap().record.clone();
    let theirs = record(&world.desk, "b.jpg", Some(3), 10);
    let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![theirs.clone()]));
    let (copy, _) = fetched(&commands)[0].clone();
    let seen_both = FileRecord {
        version: mine.version.merge(&theirs.version),
        ..theirs
    };
    let newer = edit(&world.desk, &seen_both, Some(4), 30, 30);
    let commands = planner.handle(at(2), batch(&world, &world.desk, 2, vec![newer]));
    assert_eq!(fetched(&commands), vec![("b.jpg".to_owned(), hash(4))]);
    planner.handle(at(3), Event::BlocksReady { content: hash(3) });
    planner.handle(at(3), Event::BlocksReady { content: hash(4) });
    let commands = planner.handle(at(4), Event::Applied { path: path(&copy) });
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    planner.handle(
        at(5),
        Event::Applied {
            path: path("b.jpg"),
        },
    );
    let entry = planner.entry(&path("b.jpg")).unwrap();
    assert_eq!(entry.record.content, Some(hash(4)));
}

/// Found by the corrected `sim_never_loses_content` (C7). On a case-insensitive disk the
/// remote loser's copy name clashes with an existing file, so this device cannot keep the
/// loser. It does not publish a resolution either: `desk` would take it and replace its own
/// file, the loser's only copy. Devices that can hold the copy settle the conflict instead.
#[test]
fn resolution_without_room_for_the_copy_is_not_published() {
    let world = World::new();
    let config = PlannerConfig {
        target: Target {
            case_insensitive: true,
            windows_names: false,
            ..Target::default()
        },
        ..world.config()
    };
    let mut planner = world.build(config, world.local.clone());
    let theirs = record(&world.desk, "b.jpg", Some(3), 10);
    let copy = syncroh_core::conflict::conflict_copy_name(&theirs);
    let clash = copy.as_str().to_uppercase();
    planner.handle(
        at(0),
        full_scan(vec![file("b.jpg", 2, 20), file(&clash, 9, 5)]),
    );
    let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![theirs]));
    assert!(
        commands.contains(&Command::Report(StatusEvent::NameSkipped {
            path: copy.clone(),
            reason: InvalidReason::CaseClash,
        })),
        "{commands:?}"
    );
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert!(sent_paths(&commands).is_empty(), "published: {commands:?}");
    let desk = DeviceShort::of(&world.desk.public().fingerprint());
    let merged = &planner.entry(&path("b.jpg")).unwrap().record;
    assert!(merged.version.get(desk) > 0, "{merged:?}");
}

/// Found by the corrected `sim_never_loses_content` (C7). This device's `x` loses to `peer`'s
/// newer concurrent edit, so the step that fetches `peer`'s version keeps this device's
/// version as a conflict copy. `peer`'s resolution then arrives; `peer` could not fetch this
/// device's version for its own copy. The resolution supersedes the step's record, but the
/// step still runs, so the losing version survives as a copy instead of going to trash.
#[test]
fn newer_record_does_not_drop_a_fetch_that_keeps_the_local_loser() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("x", 1, 1)]));
    let mine = planner.entry(&path("x")).unwrap().record.clone();
    let theirs = record(&world.peer, "x", Some(2), 20);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![theirs.clone()]));
    assert_eq!(fetched(&commands), vec![("x".to_owned(), hash(2))]);
    let mut version = mine.version.merge(&theirs.version);
    version
        .bump(DeviceShort::of(&world.peer.public().fingerprint()), T0 + 30)
        .unwrap();
    let resolution = FileRecord {
        version,
        content_version: mine.content_version.merge(&theirs.content_version),
        mode_version: mine.mode_version.merge(&theirs.mode_version),
        ..theirs
    };
    let commands = planner.handle(at(2), batch(&world, &world.peer, 2, vec![resolution]));
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::CancelFetch { .. })),
        "{commands:?}"
    );
    let commands = planner.handle(at(3), Event::BlocksReady { content: hash(2) });
    let [plan] = replaces(&commands)[..] else {
        panic!("{commands:?}");
    };
    assert!(
        matches!(&plan.old, OldFile::ConflictCopy(_)),
        "the local version must be kept: {plan:?}"
    );
}

/// This device resolved `b.jpg` and waits for `desk`'s losing version as a conflict copy
/// when it restarts. The wait is saved: after the first full scan the copy is fetched again,
/// and the resolution goes out once it lands. Had the copy landed before the restart, the
/// scan finds it and the resolution goes out at once.
#[test]
fn restart_resumes_a_resolution_waiting_for_its_copy() {
    let world = World::new();
    let spec = world.spec(Vec::new());
    let waiting = || {
        let mut planner = world.planner();
        planner.handle(at(0), full_scan(vec![file("b.jpg", 2, 20)]));
        let theirs = record(&world.desk, "b.jpg", Some(3), 10);
        let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![theirs]));
        let (copy, _) = fetched(&commands)[0].clone();
        assert!(
            sent_paths(&commands).is_empty(),
            "published early: {commands:?}"
        );
        let state = planner.state();
        assert_eq!(state.copy_waits.len(), 1);
        (state, copy)
    };

    let (state, copy) = waiting();
    let (mut planner, _) = Planner::restore(world.config(), world.local.clone(), &spec, state);
    let commands = planner.handle(at(2), full_scan(vec![file("b.jpg", 2, 20)]));
    assert_eq!(fetched(&commands), vec![(copy.clone(), hash(3))]);
    assert!(
        sent_paths(&commands).is_empty(),
        "published early: {commands:?}"
    );
    planner.handle(at(3), Event::BlocksReady { content: hash(3) });
    let commands = planner.handle(at(4), Event::Applied { path: path(&copy) });
    assert_eq!(
        sent_paths(&commands),
        vec![("b.jpg".to_owned(), false)],
        "{commands:?}"
    );

    let (state, copy) = waiting();
    let (mut planner, _) = Planner::restore(world.config(), world.local.clone(), &spec, state);
    let landed = ScannedFile {
        size: 10,
        mtime_ns: 10 * SECOND,
        ..file(&copy, 3, 10)
    };
    let commands = planner.handle(at(2), full_scan(vec![file("b.jpg", 2, 20), landed]));
    let mut sent = sent_paths(&commands);
    sent.sort();
    assert!(
        sent.contains(&("b.jpg".to_owned(), false)),
        "the resolution should go out: {commands:?}"
    );
    assert!(fetched(&commands).is_empty(), "{commands:?}");
}
