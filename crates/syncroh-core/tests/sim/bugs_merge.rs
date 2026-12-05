// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Regression scenarios for planner and rules bugs in merging, epochs and index resets that
//! the simulator found, each shrunk from the run whose seed its comment names.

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
    let commands = planner.handle(at(3), Event::PullDone { answered: 1 });
    assert!(commands.contains(&Command::Rescan(ScanScope::Full)));
    planner
}

/// Found by `sim_vectors_monotonic`, seed 15584200049426217400. After an index reset the
/// first full scan could not hash `y` (it was being written), so it skipped it; that scan
/// still ended the resync, and the next scan of `y` treats the stale local copy as a first
/// sync and publishes it as a new version concurrent with the cluster's, instead of
/// replacing it (decision 62).
#[test]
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

/// The world's spec with two more writers, `one` and `two`, that watch the others' records.
fn with_observers(world: &World) -> (EffectiveSpec, [Arc<SigningKey>; 2]) {
    let mut spec = world.spec(Vec::new());
    let keys = [Arc::new(key(8, "device")), Arc::new(key(9, "device"))];
    for (key, name) in keys.iter().zip(["one", "two"]) {
        let device = key.public().fingerprint();
        let entry = EffectiveDevice {
            name: name.to_owned(),
            endpoint_id: [0; 32],
            groups: BTreeSet::new(),
        };
        spec.devices.insert(device, entry);
        spec.folders.get_mut(FOLDER).unwrap().members.insert(device);
    }
    (spec, keys)
}

/// Hands `planner` the events in order, completing every disk step at once; returns the
/// batches it signed.
fn feed(planner: &mut Planner, events: Vec<Event>, clock: &mut u64) -> Vec<SignedBatch> {
    let mut queue: std::collections::VecDeque<Event> = events.into();
    let mut sent = Vec::new();
    while let Some(event) = queue.pop_front() {
        *clock += 1;
        for command in planner.handle(at(*clock), event) {
            let done = |path: &NfcPath| Event::Applied { path: path.clone() };
            match command {
                Command::RequestBlocks(request) => queue.push_back(Event::BlocksReady {
                    content: request.content,
                }),
                Command::Replace(plan) => queue.push_back(done(&plan.record.path)),
                Command::MoveToTrash(plan) => queue.push_back(done(&plan.path)),
                Command::SetMetadata(plan) => queue.push_back(done(&plan.path)),
                Command::SendBatch(batch) => sent.push(batch),
                _ => {}
            }
        }
    }
    sent
}

/// Two observers receive the same signed records in two orders, then exchange what they
/// publish until neither publishes more. Returns each one's record for `name` and the number
/// of exchange rounds.
fn observe(world: &World, name: &str, orders: [Vec<Event>; 2]) -> ([FileRecord; 2], usize) {
    let (spec, keys) = with_observers(world);
    let mut planners = keys.map(|key| {
        let mut planner = Planner::new(world.config(), key, &spec).unwrap();
        planner.handle(at(0), full_scan(Vec::new()));
        planner
    });
    let mut clock = 0;
    let mut inboxes = orders;
    let mut rounds = 0;
    while inboxes.iter().any(|inbox| !inbox.is_empty()) {
        rounds += 1;
        assert!(rounds < 10, "the observers keep publishing resolutions");
        let [first, second] = &mut planners;
        let from_first = feed(first, std::mem::take(&mut inboxes[0]), &mut clock);
        let from_second = feed(second, std::mem::take(&mut inboxes[1]), &mut clock);
        inboxes = [from_second, from_first]
            .map(|batches| batches.into_iter().map(Event::RemoteBatch).collect());
    }
    let records = planners.map(|planner| planner.entry(&path(name)).unwrap().record.clone());
    (records, rounds)
}

/// Found by `sim_converges`, seed 15716180392023553610. Three devices save `a` with the same
/// bytes: `peer` re-saves its own copy (mtime 26), `local` re-saves `desk`'s (mtime 44).
/// Merging `peer`'s with `desk`'s first keeps `peer`'s mtime but unions the content vectors,
/// so `local`'s record then loses without an mtime comparison; merging in the other order
/// keeps `local`'s. With different bytes the same order dependence leaves a different file at
/// the path, and a version its author deleted can win where merged first (seed
/// 11593161717971099497). Merges stay order dependent; decision 64 settles them: each device
/// that merges concurrent records publishes the result, and two observers that merged in
/// different orders end on the same record after a few exchanges.
#[test]
fn merge_order_changes_the_winner() {
    let world = World::new();
    let signed =
        |author: &SigningKey, sequence, record| batch(&world, author, sequence, vec![record]);
    let mut broken = Vec::new();

    let peer_first = record(&world.peer, "a", Some(1), 8);
    let peer_resave = resaved(&world.peer, &peer_first, 26, 26);
    let peer_edit = edit(&world.peer, &peer_first, Some(7), 26, 26);
    let desk = record(&world.desk, "a", Some(1), 20);
    let local_resave = resaved(&world.local, &desk, 44, 44);
    for (case, peer) in [("same bytes", peer_resave), ("different bytes", peer_edit)] {
        let peer = || signed(&world.peer, 1, peer.clone());
        let desk = || signed(&world.desk, 1, desk.clone());
        let local = || signed(&world.local, 1, local_resave.clone());
        let orders = [vec![peer(), desk(), local()], vec![desk(), local(), peer()]];
        let ([one, two], rounds) = observe(&world, "a", orders);
        if one != two {
            broken.push(format!("{case}: {one:?} and {two:?} after {rounds} rounds"));
        }
    }

    // `peer` writes `b` and deletes it while `local` writes its own `b`.
    let local_write = record(&world.local, "b", Some(3), 3);
    let peer_write = record(&world.peer, "b", Some(4), 10);
    let peer_delete = edit(&world.peer, &peer_write, None, 13, 13);
    let local = || signed(&world.local, 1, local_write.clone());
    let write = || signed(&world.peer, 1, peer_write.clone());
    let delete = || signed(&world.peer, 2, peer_delete.clone());
    let orders = [
        vec![local(), write(), delete()],
        vec![write(), delete(), local()],
    ];
    let ([one, two], rounds) = observe(&world, "b", orders);
    if one != two || one.content != Some(hash(3)) {
        broken.push(format!(
            "superseded: {one:?} and {two:?} after {rounds} rounds"
        ));
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// Decision 64: two devices that resolve the same conflict publish records with the same
/// payload, which merge without a conflict and without another resolution.
#[test]
fn concurrent_resolutions_of_one_conflict_merge_silently() {
    let world = World::new();
    let ours = record(&world.peer, "c", Some(1), 10);
    let theirs = record(&world.desk, "c", Some(2), 20);
    let events = || {
        vec![
            batch(&world, &world.peer, 1, vec![ours.clone()]),
            batch(&world, &world.desk, 1, vec![theirs.clone()]),
        ]
    };
    let ([one, two], rounds) = observe(&world, "c", [events(), events()]);
    assert_eq!(one, two);
    assert_eq!(one.content, Some(hash(2)));
    // Round one: both resolve and publish. Round two: each merges the other's resolution and
    // publishes nothing, so there is no third round.
    assert_eq!(rounds, 2);
    assert!(ours.version.seen_by(&one.version) && theirs.version.seen_by(&one.version));
}

/// Found by `sim_index_reset_does_not_resurrect` while writing it. A device loses its index
/// while offline: its pull reaches nobody, so `PullDone` comes at once ("every reachable
/// peer has sent its batches" holds for none), and the rescan with an empty index publishes
/// every file as new. A file the cluster deleted meanwhile comes back everywhere
/// (decision 62).
#[test]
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
