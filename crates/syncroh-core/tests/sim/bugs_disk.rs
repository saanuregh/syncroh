// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Planner bugs in disk steps, names and parked paths that the simulator found, each shrunk
//! to a scenario. They stay ignored until the planner is fixed; each comment names the seed
//! of the run that first showed the bug.

use crate::fs::FsMode;
use crate::ops::{Op, apply, name};
use crate::planner_support::*;
use crate::sim::Sim;
use crate::{check, setup};
use syncroh_core::index::LocalState;

/// Found by `sim_converges`, seed 63812964027. A file inside a new directory: the directory
/// gets the time it was created on each device, the planner never applies directory mtimes
/// (no `SetMetadata` for directories) but `unchanged` compares them on every scan, so each
/// device re-publishes the directory with its own mtime, forever.
#[test]
#[ignore = "planner bug: directory mtimes are compared on scan but never applied"]
fn directory_mtime_is_republished_forever() {
    let mode = FsMode {
        dir_mtimes: true,
        ..FsMode::default()
    };
    let nodes = vec![setup("local", 2, mode), setup("peer", 3, mode)];
    let mut sim = Sim::strict(1, nodes);
    sim.run_steps(100);
    let write = Op::Write {
        node: 0,
        name: name("d/x.txt"),
        content: 1,
    };
    apply(&mut sim, &write);
    assert!(sim.drain(), "the directory record never stops changing");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// Found by `sim_converges`, seed 4880032135984977103. A file `d` becomes a directory holding
/// `d/x.txt`. A receiver starts both steps at once; when the child's replace runs while `d` is
/// still a file it fails, the rescan finds the child still absent, and the child is parked
/// until a new record for it arrives, which never happens.
#[test]
#[ignore = "planner bug: a child created before its parent turns into a directory stays parked"]
fn child_of_file_turned_directory_stays_parked() {
    let file_d = name("d");
    let mut stuck = Vec::new();
    for seed in 0..16 {
        let nodes = vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, FsMode::default()),
        ];
        let mut sim = Sim::strict(seed, nodes);
        let write_d = Op::Write {
            node: 0,
            name: file_d,
            content: 1,
        };
        apply(&mut sim, &write_d);
        assert!(sim.drain());
        let into_dir = Op::Rename {
            node: 0,
            from: file_d,
            to: name("d/x.txt"),
        };
        apply(&mut sim, &into_dir);
        let settled = sim.drain();
        let broken = check::converged(&sim);
        if !settled || !broken.is_empty() {
            stuck.push((seed, broken));
        }
    }
    assert!(stuck.is_empty(), "{stuck:#?}");
}

/// Found by `sim_converges`, seed 17037348468829690955. A case-insensitive device receives
/// `b.txt`, then `B.txt` in a later batch while `b.txt` is still being fetched. The name check
/// only counts paths already on disk, so both are fetched; `b.txt` lands, `B.txt` fails, the
/// rescan of `B.txt` reports the file as `b.txt`, so the planner sees its path unchanged and
/// parks it forever instead of marking it a case clash.
#[test]
#[ignore = "planner bug: the name check ignores steps in flight, so a case clash stays parked"]
fn case_clash_with_a_fetch_in_flight_stays_parked() {
    let insensitive = FsMode {
        case_insensitive: true,
        ..FsMode::default()
    };
    let mut stuck = Vec::new();
    for seed in 0..16 {
        let nodes = vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, insensitive),
        ];
        let mut sim = Sim::strict(seed, nodes);
        sim.run_steps(50);
        let lower = Op::Write {
            node: 0,
            name: name("b.txt"),
            content: 1,
        };
        apply(&mut sim, &lower);
        sim.run_steps(4);
        let upper = Op::Write {
            node: 0,
            name: name("B.txt"),
            content: 2,
        };
        apply(&mut sim, &upper);
        let settled = sim.drain();
        let broken = check::converged(&sim);
        if !settled || !broken.is_empty() {
            stuck.push((seed, broken));
        }
    }
    assert!(stuck.is_empty(), "{stuck:#?}");
}

/// Found by `sim_converges`, seed 13469262861013018855. `peer` publishes `y` twice; the first
/// content is overwritten before this device fetches it, so no device can serve it. The
/// second record waits behind the fetch in flight; when the fetch fails the rescan finds the
/// disk unchanged, so both records are parked and the newer one, whose content is available,
/// is never fetched.
#[test]
#[ignore = "planner bug: newer records stay parked behind a fetch whose content is gone"]
fn newer_record_parked_behind_unfetchable_content() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![]));
    let first = record(&world.peer, "y", Some(1), 1);
    let second = edit(&world.peer, &first, Some(2), 2, 2);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![first]));
    assert_eq!(fetched(&commands), vec![("y".to_owned(), hash(1))]);
    planner.handle(at(2), batch(&world, &world.peer, 2, vec![second]));
    // Content 1 is gone from every device, so the transfer fails.
    let commands = planner.handle(at(3), Event::ApplyFailed { path: path("y") });
    assert!(commands.contains(&Command::Rescan(ScanScope::Paths(vec![path("y")]))));
    let commands = planner.handle(at(4), scan_of(&["y"], vec![]));
    assert_eq!(
        fetched(&commands),
        vec![("y".to_owned(), hash(2))],
        "the newer record should be fetched: {commands:?}"
    );
}

/// Found by `sim_converges`, seed 12480181531817562450. `local` resolved a conflict on
/// `b.txt` while this device was away and published the conflict copy as an ordinary record.
/// Receiving both versions and that copy record, this device plans two steps that create the
/// same copy name: the copy record itself, and the replace of `b.txt` that keeps the local
/// loser under that name. Whichever runs second meets an occupied name; storage that never
/// overwrites fails it, and the path is parked.
#[test]
#[ignore = "planner bug: a conflict copy that already exists is planned again"]
fn conflict_copy_planned_twice() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![]));
    let older = record(&world.peer, "b.txt", Some(1), 2);
    let newer = record(&world.desk, "b.txt", Some(2), 36);
    let copy_name = syncroh_core::conflict::conflict_copy_name(&older);
    let published_copy = record(&world.desk, copy_name.as_str(), Some(1), 2);

    planner.handle(at(1), batch(&world, &world.peer, 1, vec![older]));
    planner.handle(at(2), Event::BlocksReady { content: hash(1) });
    planner.handle(
        at(3),
        Event::Applied {
            path: path("b.txt"),
        },
    );

    let mut commands = planner.handle(
        at(4),
        batch(&world, &world.desk, 1, vec![newer, published_copy]),
    );
    commands.extend(planner.handle(at(5), Event::BlocksReady { content: hash(1) }));
    commands.extend(planner.handle(at(6), Event::BlocksReady { content: hash(2) }));
    let plans = replaces(&commands);
    let creates_copy = plans.iter().any(|plan| plan.record.path == copy_name);
    let keeps_old_as_copy = plans
        .iter()
        .any(|plan| plan.old == OldFile::ConflictCopy(copy_name.clone()));
    assert!(
        !(creates_copy && keeps_old_as_copy),
        "two steps create {copy_name}: {plans:#?}"
    );
}

/// Found by `sim_converges`, seed 2444040543818549209; the root cause shared with the parked
/// paths above. A step fails because the disk briefly differed (here a directory the planner
/// had not scanned yet, which the user then removed). The rescan shows the disk as the step
/// expected, so the path is parked; it is retried only when a new remote record for it
/// arrives. No later scan or timer retries it, so a step that would now succeed never runs.
#[test]
#[ignore = "planner bug: a parked step is never retried, even when it would now succeed"]
fn parked_step_is_never_retried() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![]));
    let directory = dir_record(&world.desk, "d", 0);
    let commands = planner.handle(at(1), batch(&world, &world.desk, 1, vec![directory]));
    assert_eq!(replaces(&commands).len(), 1);
    // A directory the planner had not seen was there; the user removes it right after.
    planner.handle(at(2), Event::ApplyFailed { path: path("d") });
    let commands = planner.handle(at(3), scan_of(&["d"], vec![]));
    assert!(reports(&commands).contains(&&StatusEvent::ApplyStuck { path: path("d") }));
    let mut retried = false;
    for second in 4..10 {
        let commands = planner.handle(at(second), full_scan(vec![]));
        retried |= !replaces(&commands).is_empty();
    }
    assert!(retried, "later full scans never retry the parked step");
}

/// Found by `sim_converges`, seed 16424579355415131672. On the receive-only `nas` the user
/// adds `d/x.txt`, which stays local and unsent; the cluster then makes `d` a file. The
/// directory check counts only index entries, not unsent ones, so the planner replaces `d`
/// as if it were an empty directory; storage refuses (it is not empty), the rescan finds the
/// disk unchanged, and `d` is parked forever.
#[test]
#[ignore = "planner bug: a receive-only device's unsent child makes the cluster's file stick"]
fn unsent_child_blocks_cluster_file_forever() {
    let world = World::new();
    let nas = Arc::new(key(4, "device"));
    let mut planner = Planner::new(world.config(), nas, &world.spec(Vec::new())).unwrap();
    let local_files = || vec![dir("d", 0), file("d/x.txt", 1, 1)];
    let commands = planner.handle(at(0), full_scan(local_files()));
    assert!(
        reports(&commands).contains(&&StatusEvent::LocalChangeNotAllowed {
            path: path("d/x.txt")
        })
    );
    let cluster_file = record(&world.peer, "d", Some(2), 5);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![cluster_file]));
    let commands = planner.handle(at(2), Event::BlocksReady { content: hash(2) });
    let [plan] = replaces(&commands)[..] else {
        panic!("expected the replace of `d`: {commands:?}");
    };
    assert_eq!(plan.expected, DiskState::Dir);
    // `d` still holds the user's file, so storage refuses.
    planner.handle(at(3), Event::ApplyFailed { path: path("d") });
    let rescan = Event::Scanned(ScanResult {
        scope: ScanScope::Paths(vec![path("d")]),
        found: local_files(),
    });
    let commands = planner.handle(at(4), rescan);
    assert!(
        !reports(&commands).contains(&&StatusEvent::ApplyStuck { path: path("d") }),
        "`d` is parked for good behind the unsent child: {commands:?}"
    );
}

/// Found by `sim_converges`, seed 8695370083036814619. A case-insensitive device creates
/// `d/x.txt` (and so the directory `d`), then hears of `D`, `D/x.txt` and the record for `d`
/// together. The name check marks all three a case clash, including `d`, which must exist as
/// the parent of the present `d/x.txt`; `d/x.txt` itself stays present though it is under a
/// clashing name. The index and the disk disagree from then on, and worse: the name check
/// skips invalid entries, so a later `D` passes it, fails against the `d` on disk and is
/// parked again after every retry (seed 12651821835877679723).
#[test]
#[ignore = "planner bug: a directory holding a present file is marked a case clash"]
fn case_clash_marks_an_existing_parent_invalid() {
    let world = World::new();
    let config = PlannerConfig {
        target: Target {
            case_insensitive: true,
            windows_names: false,
        },
        ..world.config()
    };
    let mut planner = Planner::new(config, world.local.clone(), &world.spec(Vec::new())).unwrap();
    planner.handle(at(0), full_scan(vec![]));
    let child = record(&world.peer, "d/x.txt", Some(1), 1);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![child]));
    planner.handle(at(2), Event::BlocksReady { content: hash(1) });
    planner.handle(
        at(3),
        Event::Applied {
            path: path("d/x.txt"),
        },
    );
    let clashing = vec![
        dir_record(&world.peer, "D", 2),
        record(&world.peer, "D/x.txt", Some(2), 2),
        dir_record(&world.peer, "d", 2),
    ];
    planner.handle(at(4), batch(&world, &world.peer, 2, clashing));
    let parent = planner.entry(&path("d")).unwrap().local;
    let child = planner.entry(&path("d/x.txt")).unwrap().local;
    assert!(
        !matches!(parent, LocalState::Invalid(_)) || matches!(child, LocalState::Invalid(_)),
        "`d` is {parent:?} while `d/x.txt` under it is {child:?}"
    );
}
