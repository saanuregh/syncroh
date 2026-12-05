// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Planner and rules bugs in merging, epochs and index resets that the simulator found, each
//! shrunk to a scenario. They stay ignored until fixed; each comment names the seed of the
//! run that first showed the bug.

use crate::fs::FsMode;
use crate::ops::{Op, apply, name};
use crate::planner_support::*;
use crate::sim::Sim;
use crate::{check, setup};

/// Found by `sim_converges`, seed 214937919685912365. `desk` publishes `a.txt` in epoch 1;
/// `local` receives it, `peer` is cut off. `desk` loses its index and starts epoch 2: it pulls
/// `a.txt` back from `local`, so it never re-publishes it. When `peer` reconnects it hears
/// `desk`'s first epoch-2 batch before the epoch-1 ones, then refuses those as `OldEpoch`
/// replays, so `peer` never learns `a.txt` while the others keep it.
#[test]
#[ignore = "planner bug: a peer that saw an author's new epoch first refuses its older records"]
fn old_epoch_records_refused_after_new_epoch_seen() {
    let mut diverged = Vec::new();
    for seed in 0..16 {
        let nodes = vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, FsMode::default()),
            setup("desk", 7, FsMode::default()),
        ];
        let mut sim = Sim::strict(seed, nodes);
        sim.settle();
        let (local, peer, desk) = (0, 1, 2);
        sim.isolate(peer);
        let write = |node, text: &str, content| Op::Write {
            node,
            name: name(text),
            content,
        };
        apply(&mut sim, &write(desk, "a.txt", 1));
        apply(&mut sim, &Op::Rescan { node: desk });
        sim.settle();
        assert!(sim.nodes[local].planner.entry(&path("a.txt")).is_some());
        sim.reset_index(desk);
        sim.settle();
        apply(&mut sim, &write(desk, "b.txt", 2));
        apply(&mut sim, &Op::Rescan { node: desk });
        sim.heal();
        let settled = sim.drain();
        let broken = check::converged(&sim);
        if !settled || !broken.is_empty() {
            diverged.push((seed, broken));
        }
    }
    assert!(diverged.is_empty(), "{diverged:#?}");
}

/// Found by `sim_vectors_monotonic`, seed 2925916291797747429. A step applying a merged
/// record (`desk`'s content, `peer`'s exec bit) reaches the disk, then the device restarts
/// before `Applied`. The saved state keeps only the step's raw remote record, and the rescan
/// commits it because its content matches the disk, so the index version goes backwards and
/// `peer`'s change drops out of the vector. `take_waiting_match` needs no restart: seed
/// 17871064844372375536 reaches it when a step fails because the user saved the same bytes
/// as the waiting record.
#[test]
#[ignore = "planner bug: restart mid-step commits the raw remote record over a merged one"]
fn restart_mid_step_commits_unmerged_record() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![]));
    let base = record(&world.peer, "y", Some(2), 8);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![base.clone()]));
    planner.handle(at(2), Event::BlocksReady { content: hash(2) });
    planner.handle(at(3), Event::Applied { path: path("y") });

    let mut chmod_version = base.version.clone();
    chmod_version
        .bump(DeviceShort::of(&world.peer.public().fingerprint()), T0 + 46)
        .unwrap();
    let chmod = FileRecord {
        exec: true,
        version: chmod_version.clone(),
        mode_version: chmod_version,
        ..base.clone()
    };
    planner.handle(at(4), batch(&world, &world.peer, 2, vec![chmod.clone()]));
    planner.handle(at(5), Event::Applied { path: path("y") });
    assert_eq!(
        planner.entry(&path("y")).unwrap().record.version,
        chmod.version
    );

    // `desk` edits the base concurrently with the chmod: content 3 wins, exec stays true.
    let desk_edit = edit(&world.desk, &base, Some(3), 32, 50);
    planner.handle(at(6), batch(&world, &world.desk, 1, vec![desk_edit]));
    let commands = planner.handle(at(7), Event::BlocksReady { content: hash(3) });
    let [plan] = replaces(&commands)[..] else {
        panic!("expected the merged replace: {commands:?}");
    };
    assert!(plan.record.exec);
    // The replace reaches the disk; the process dies before `Applied`.
    let state = planner.state();
    let (mut planner, _) = Planner::restore(
        world.config(),
        world.local.clone(),
        &world.spec(Vec::new()),
        state,
    )
    .unwrap();
    let on_disk = ScannedFile {
        exec: true,
        ..file("y", 3, 32)
    };
    planner.handle(at(8), full_scan(vec![on_disk]));
    let after = &planner.entry(&path("y")).unwrap().record.version;
    assert!(
        chmod.version.seen_by(after),
        "version went from {:?} to {after:?}",
        chmod.version
    );
}

/// A device whose index was reset holds `y` with content 4; the cluster has 4 and then 1.
fn reset_with_stale_copy(world: &World) -> Planner {
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("y", 4, 2)]));
    planner.handle(at(1), Event::IndexReset { epoch: 2 });
    let old = record(&world.peer, "y", Some(4), 2);
    let new = edit(&world.peer, &old, Some(1), 26, 26);
    planner.handle(at(2), batch(world, &world.peer, 1, vec![old, new]));
    let commands = planner.handle(at(3), Event::PullDone);
    assert!(commands.contains(&Command::Rescan(ScanScope::Full)));
    planner
}

/// Found by `sim_vectors_monotonic`, seed 15584200049426217400. After an index reset the
/// first full scan could not hash `y` (it was being written), so it skipped it; that scan
/// still ended the resync, and the next scan of `y` treats the stale local copy as a first
/// sync and publishes it as a new version concurrent with the cluster's, instead of
/// replacing it (decision 62).
#[test]
#[ignore = "planner bug: a file the first scan after a reset could not hash skips the resync"]
fn unhashed_file_after_reset_is_republished() {
    let world = World::new();
    let mut planner = reset_with_stale_copy(&world);
    let unhashed = ScannedFile {
        content: None,
        ..file("y", 4, 2)
    };
    planner.handle(at(4), full_scan(vec![unhashed]));
    let commands = planner.handle(at(5), scan_of(&["y"], vec![file("y", 4, 2)]));
    assert!(
        sent_paths(&commands).is_empty(),
        "the stale copy must not be re-sent: {commands:?}"
    );
}

/// Found while reading the run above. Decision 62 makes a conflict copy only of a local file
/// whose content matches no known version; content 4 is the cluster's previous version of
/// `y`, yet the resync keeps it as a conflict copy, because the index holds only the latest
/// record.
#[test]
#[ignore = "deviation from decision 62: a stale but known version becomes a conflict copy"]
fn resync_copies_a_known_older_version() {
    let world = World::new();
    let mut planner = reset_with_stale_copy(&world);
    planner.handle(at(4), full_scan(vec![file("y", 4, 2)]));
    let commands = planner.handle(at(5), Event::BlocksReady { content: hash(1) });
    let [plan] = replaces(&commands)[..] else {
        panic!("expected the cluster's version to take the path: {commands:?}");
    };
    assert_eq!(plan.old, OldFile::Trash, "content 4 is a known version");
}

/// Found by `sim_vectors_monotonic`, seed 3975909361519729352; seed 2762588871285408567
/// shows the same drop for a step `blocked` behind a full directory, which the same line in
/// `merge_remote` removes. The guard holds `peer`'s
/// delete of `y`; then `desk`'s edit of `y`, concurrent with both `peer`'s create and its
/// delete, arrives. `merge_remote` drops the held step as if the new record replaced it, so
/// the delete is never merged: this device keeps `peer`'s deleted content as the winner,
/// while every other device merges the delete and keeps `desk`'s edit (an edit beats a
/// delete).
#[test]
#[ignore = "planner bug: a concurrent record drops a delete the guard holds"]
fn concurrent_record_drops_held_delete() {
    let world = World::new();
    let guard = GuardSettings {
        percent: 50,
        min_files: 0,
        window: Duration::from_secs(600),
    };
    let mut planner = world.planner_with(guard, Vec::new());
    planner.handle(at(0), full_scan(vec![]));
    let created = record(&world.peer, "y", Some(1), 40);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![created.clone()]));
    planner.handle(at(2), Event::BlocksReady { content: hash(1) });
    planner.handle(at(3), Event::Applied { path: path("y") });
    let deleted = edit(&world.peer, &created, None, 46, 46);
    let commands = planner.handle(at(4), batch(&world, &world.peer, 2, vec![deleted.clone()]));
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::PauseFolder(_))),
        "the guard holds the delete: {commands:?}"
    );

    let concurrent = record(&world.desk, "y", Some(5), 29);
    planner.handle(at(5), batch(&world, &world.desk, 1, vec![concurrent]));
    planner.handle(at(6), Event::GuardConfirmed);
    planner.handle(at(7), Event::BlocksReady { content: hash(5) });
    planner.handle(at(8), Event::Applied { path: path("y") });
    let entry = &planner.entry(&path("y")).unwrap().record;
    assert!(
        deleted.version.seen_by(&entry.version),
        "the held delete was dropped: {entry:?}"
    );
    assert_eq!(entry.content, Some(hash(5)), "the edit beats the delete");
}

/// What a device holds after merging `remote` into `local`.
fn merged(local: &FileRecord, remote: &FileRecord) -> FileRecord {
    use syncroh_core::conflict::{Resolution, resolve};
    match resolve(local, remote, DEFAULT_MTIME_TOLERANCE_NS) {
        Resolution::InSync | Resolution::KeepLocal => local.clone(),
        Resolution::TakeRemote => remote.clone(),
        Resolution::Merged(record) | Resolution::Conflict { winner: record, .. } => record,
    }
}

/// `record` re-saved by `author` with the same bytes at `mtime_s`: only the version moves.
fn resaved(author: &SigningKey, record: &FileRecord, mtime_s: i64, seconds: u64) -> FileRecord {
    let device = DeviceShort::of(&author.public().fingerprint());
    let mut version = record.version.clone();
    version.bump(device, T0 + seconds).unwrap();
    FileRecord {
        mtime_ns: mtime_s * SECOND,
        version,
        modified_by: device,
        ..record.clone()
    }
}

/// Found by `sim_converges`, seed 15716180392023553610. Three devices save `a` with the same
/// bytes: `peer` re-saves its own copy (mtime 26), `local` re-saves `desk`'s (mtime 44).
/// Merging `peer`'s with `desk`'s first keeps `peer`'s mtime but unions the content vectors,
/// so `local`'s record then loses without an mtime comparison; merging in the other order
/// keeps `local`'s. Devices end with equal vectors and different records, and since merged
/// records are never re-sent nothing ever reconciles them (the task 4-6 log expected the
/// next exchange to). With different bytes the same order dependence leaves a different file
/// at the path on different devices, and a version its author deleted can win on one device.
#[test]
#[ignore = "planner bug: merge order changes the winner, and equal vectors never reconcile"]
fn merge_order_changes_the_winner() {
    let world = World::new();
    let peer_first = record(&world.peer, "a", Some(1), 8);
    let peer_resave = resaved(&world.peer, &peer_first, 26, 26);
    let desk = record(&world.desk, "a", Some(1), 20);
    let local_resave = resaved(&world.local, &desk, 44, 44);

    let held = |record: FileRecord| FileRecord {
        sequence: 0,
        ..record
    };
    let mut broken = Vec::new();

    let on_peer = merged(&merged(&peer_resave, &desk), &local_resave);
    let elsewhere = merged(&merged(&desk, &local_resave), &peer_resave);
    assert_eq!(on_peer.version, elsewhere.version);
    if held(on_peer.clone()) != held(elsewhere.clone()) {
        broken.push(format!(
            "same bytes: mtime {} here, {} elsewhere",
            on_peer.mtime_ns / SECOND,
            elsewhere.mtime_ns / SECOND
        ));
    }

    // With different bytes the path itself diverges.
    let peer_edit = edit(&world.peer, &peer_first, Some(7), 26, 26);
    let on_peer = merged(&merged(&peer_edit, &desk), &local_resave);
    let elsewhere = merged(&merged(&desk, &local_resave), &peer_edit);
    assert_eq!(on_peer.version, elsewhere.version);
    if on_peer.content != elsewhere.content {
        broken.push("different bytes: the winning content depends on merge order".to_owned());
    }

    // Seed 11593161717971099497, no re-save: `peer` writes `b` and deletes it while `local`
    // writes its own `b`. A device that merged `local`'s with `peer`'s write first keeps
    // `peer`'s deleted bytes, as the merged live record beats the delete; the others keep
    // `local`'s.
    let local_write = record(&world.local, "b", Some(3), 3);
    let peer_write = record(&world.peer, "b", Some(4), 10);
    let peer_delete = edit(&world.peer, &peer_write, None, 13, 13);
    let on_local = merged(&merged(&local_write, &peer_write), &peer_delete);
    let elsewhere = merged(&merged(&peer_write, &peer_delete), &local_write);
    assert_eq!(on_local.version, elsewhere.version);
    if on_local.content != elsewhere.content {
        broken.push("superseded: the author's deleted bytes win where merged first".to_owned());
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// Found by `sim_index_reset_does_not_resurrect` while writing it. A device loses its index
/// while offline: its pull reaches nobody, so `PullDone` comes at once ("every reachable
/// peer has sent its batches" holds for none), and the rescan with an empty index publishes
/// every file as new. A file the cluster deleted meanwhile comes back everywhere
/// (decision 62).
#[test]
#[ignore = "planner bug: an index reset that pulled from nobody re-sends every file"]
fn reset_while_offline_republishes_everything() {
    let nodes = vec![
        setup("local", 2, FsMode::default()),
        setup("peer", 3, FsMode::default()),
    ];
    let mut sim = Sim::strict(1, nodes);
    let (local, peer) = (0, 1);
    apply(
        &mut sim,
        &Op::Write {
            node: local,
            name: name("a.txt"),
            content: 1,
        },
    );
    apply(&mut sim, &Op::Rescan { node: local });
    assert!(sim.drain());
    sim.isolate(peer);
    apply(
        &mut sim,
        &Op::Delete {
            node: local,
            name: name("a.txt"),
        },
    );
    apply(&mut sim, &Op::Rescan { node: local });
    sim.settle();
    sim.reset_index(peer);
    sim.settle();
    assert!(sim.drain());
    let entry = sim.nodes[local].planner.entry(&path("a.txt")).unwrap();
    assert!(entry.record.deleted, "a.txt came back: {:?}", entry.record);
}

/// The task 7 log lists this gap: "a refused change stays unsent if the device later gains
/// write". `nas` is receive-only; its user adds `a.txt`, which stays local. The spec then
/// lets `nas` write, but `a.txt` never reaches the cluster.
#[test]
#[ignore = "planner gap (task 7 log): a refused change stays unsent after the device gains write"]
fn refused_change_unsent_after_write_granted() {
    let nodes = vec![
        setup("local", 2, FsMode::default()),
        setup("nas", 4, FsMode::default()),
    ];
    let mut sim = Sim::strict(1, nodes);
    let (local, nas) = (0, 1);
    assert!(sim.drain());
    apply(
        &mut sim,
        &Op::Write {
            node: nas,
            name: name("a.txt"),
            content: 1,
        },
    );
    apply(&mut sim, &Op::Rescan { node: nas });
    assert!(sim.drain());
    assert!(sim.nodes[local].planner.entry(&path("a.txt")).is_none());

    let mut spec = sim.spec.clone();
    spec.folders.get_mut(FOLDER).unwrap().receive_only.clear();
    sim.set_spec(spec);
    assert!(sim.drain());
    assert!(
        sim.nodes[local].planner.entry(&path("a.txt")).is_some(),
        "nas's file never left nas"
    );
}
