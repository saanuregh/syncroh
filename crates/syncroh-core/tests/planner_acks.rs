// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a device acknowledges (M2 decision 3): `committed_progress` counts only sequences
//! whose records are committed to the index.

mod planner_support;

use planner_support::*;

/// The acknowledged next sequence of `author` in `epoch`, and the received one.
fn acked(planner: &Planner, author: &SigningKey, epoch: u64) -> (Option<u64>, Option<u64>) {
    let author = author.public().fingerprint();
    let committed = planner
        .committed_progress()
        .into_iter()
        .find(|&(a, e, _)| a == author && e == epoch)
        .map(|(_, _, next)| next);
    let received = planner
        .batch_request()
        .seen
        .get(&author)
        .and_then(|epochs| epochs.iter().find(|p| p.epoch == epoch))
        .map(|p| p.next_seq);
    (committed, received)
}

/// Answers every step and fetch as done, until the planner asks for nothing more.
fn complete(planner: &mut Planner, seconds: u64, commands: Vec<Command>) {
    let mut queue = commands;
    while !queue.is_empty() {
        let mut next = Vec::new();
        for command in queue {
            let event = match &command {
                Command::RequestBlocks(request) => Event::BlocksReady {
                    content: request.content,
                },
                Command::Replace(plan) => Event::Applied {
                    path: plan.record.path.clone(),
                },
                Command::MoveToTrash(plan) => Event::Applied {
                    path: plan.path.clone(),
                },
                Command::SetMetadata(plan) => Event::Applied {
                    path: plan.path.clone(),
                },
                _ => continue,
            };
            next.extend(planner.handle(at(seconds), event));
        }
        queue = next;
    }
}

fn sent(commands: &[Command]) -> Vec<FileRecord> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::SendBatch(batch) => Some(batch.records.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn applied_records_count_and_records_in_a_step_do_not() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let first = record(&world.peer, "a.jpg", Some(1), 10);
    let fetching = planner.handle(at(1), batch(&world, &world.peer, 1, vec![first.clone()]));
    assert_eq!(acked(&planner, &world.peer, 7), (Some(1), Some(2)));

    let newer = edit(&world.peer, &first, Some(2), 20, 20);
    let other = record(&world.peer, "b.jpg", Some(3), 10);
    let commands = planner.handle(at(2), batch(&world, &world.peer, 2, vec![newer, other]));
    assert_eq!(acked(&planner, &world.peer, 7), (Some(1), Some(4)));

    complete(
        &mut planner,
        3,
        fetching.into_iter().chain(commands).collect(),
    );
    assert_eq!(
        planner.entry(&path("a.jpg")).unwrap().record.content,
        Some(hash(2))
    );
    assert_eq!(acked(&planner, &world.peer, 7), (Some(4), Some(4)));
}

#[test]
fn own_epoch_is_acknowledged_at_its_next_sequence() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    let me = world.local.public().fingerprint();
    assert_eq!(planner.epoch(), 1);
    assert!(planner.committed_progress().contains(&(me, 1, 2)));
}

/// `nas` is receive-only: its batch is refused, progress moves past it, the acknowledgement
/// does not, also once a later batch of it is refused as well and across a restart.
#[test]
fn refused_batches_are_not_acknowledged() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let refused = record(&world.nas, "a.jpg", Some(1), 10);
    planner.handle(at(1), batch(&world, &world.nas, 1, vec![refused]));
    let later = record(&world.nas, "b.jpg", Some(2), 10);
    planner.handle(at(2), batch(&world, &world.nas, 2, vec![later]));
    assert_eq!(acked(&planner, &world.nas, 7), (Some(1), Some(3)));

    let spec = world.spec(Vec::new());
    let (restored, _) =
        Planner::restore(world.config(), world.local.clone(), &spec, planner.state());
    assert_eq!(acked(&restored, &world.nas, 7), (Some(1), Some(3)));

    // A spec that lets nas write rewinds its progress to fetch the batch again; the
    // acknowledgement never goes past what is received.
    let mut spec = world.spec(Vec::new());
    spec.folders.get_mut(FOLDER).unwrap().receive_only.clear();
    planner.handle(at(3), Event::SpecChanged(spec));
    assert_eq!(acked(&planner, &world.nas, 7), (Some(1), Some(1)));
    let again = record(&world.nas, "a.jpg", Some(1), 10);
    let commands = planner.handle(at(4), batch(&world, &world.nas, 1, vec![again]));
    assert_eq!(acked(&planner, &world.nas, 7), (Some(1), Some(2)));
    complete(&mut planner, 5, commands);
    assert_eq!(acked(&planner, &world.nas, 7), (Some(2), Some(2)));
}

/// Incoming deletes the guard holds are not acknowledged until confirmed and applied.
#[test]
fn deletes_the_guard_holds_are_not_acknowledged() {
    let world = World::new();
    let guard = GuardSettings {
        percent: 50,
        min_files: 3,
        window: Duration::from_secs(600),
    };
    let mut planner = world.planner_with(guard, Vec::new());
    let names = ["f0.jpg", "f1.jpg", "f2.jpg", "f3.jpg"];
    let commands = planner.handle(
        at(0),
        full_scan(names.iter().map(|name| file(name, 1, 10)).collect()),
    );
    let tombstones: Vec<FileRecord> = sent(&commands)
        .iter()
        .map(|own| edit(&world.peer, own, None, 20, 20))
        .collect();
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, tombstones));
    assert_eq!(planner.held_deletes().count(), 4, "{commands:?}");
    assert_eq!(acked(&planner, &world.peer, 7), (Some(1), Some(5)));

    let commands = planner.handle(at(2), Event::GuardConfirmed);
    complete(&mut planner, 3, commands);
    assert_eq!(planner.held_deletes().count(), 0);
    assert_eq!(acked(&planner, &world.peer, 7), (Some(5), Some(5)));
}

/// Decision 68: a conflicting record held unmerged until the path is scanned or representable is
/// not acknowledged, also across a restart; a `NeedsScan` placeholder stays uncommitted until
/// scanned, while an `Invalid` placeholder is already settled and acknowledged.
#[test]
fn records_held_unmerged_are_not_acknowledged() {
    let world = World::new();
    let mut planner = world.planner();
    let theirs = record(&world.peer, "a.txt", Some(1), 10);
    let concurrent = record(&world.desk, "a.txt", Some(2), 20);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![theirs]));
    planner.handle(at(2), batch(&world, &world.desk, 1, vec![concurrent]));
    assert_eq!(planner.waiting_scan().count(), 1);
    assert_eq!(acked(&planner, &world.peer, 7), (Some(1), Some(2)));
    assert_eq!(acked(&planner, &world.desk, 7), (Some(1), Some(2)));

    let spec = world.spec(Vec::new());
    let (mut restored, _) =
        Planner::restore(world.config(), world.local.clone(), &spec, planner.state());
    assert_eq!(acked(&restored, &world.peer, 7), (Some(1), Some(2)));
    assert_eq!(acked(&restored, &world.desk, 7), (Some(1), Some(2)));
    let commands = restored.handle(at(3), full_scan(vec![file("a.txt", 1, 10)]));
    complete(&mut restored, 4, commands);
    assert_eq!(restored.waiting_scan().count(), 0);
    assert_eq!(acked(&restored, &world.peer, 7), (Some(2), Some(2)));
    assert_eq!(acked(&restored, &world.desk, 7), (Some(2), Some(2)));

    // Under a case clash (`LocalState::Invalid`), the stored record is acknowledged while the
    // conflicting record held unmerged beside it is not.
    let mut clash_config = world.config();
    clash_config.target.case_insensitive = true;
    let mut clashing = world.build(clash_config, world.local.clone());
    clashing.handle(at(0), full_scan(vec![file("B.txt", 1, 10)]));
    let first = record(&world.peer, "b.txt", Some(2), 10);
    let second = record(&world.desk, "b.txt", Some(3), 20);
    clashing.handle(at(1), batch(&world, &world.peer, 1, vec![first]));
    clashing.handle(at(2), batch(&world, &world.desk, 1, vec![second]));
    assert_eq!(clashing.waiting_scan().count(), 1);
    assert_eq!(acked(&clashing, &world.peer, 7), (Some(2), Some(2)));
    assert_eq!(acked(&clashing, &world.desk, 7), (Some(1), Some(2)));
}

/// Records received before a scan (`LocalState::NeedsScan`) stay uncommitted until a scan
/// reconciles them with disk: an absent tombstone commits on scan, a live file commits once
/// fetched, and a directory tombstone blocked by a live child stays uncommitted across reset.
#[test]
fn needs_scan_records_are_not_acknowledged_until_scanned() {
    let world = World::new();
    let mut planner = world.planner();
    let gone = record(&world.peer, "gone.txt", None, 10);
    let live = record(&world.peer, "new.txt", Some(1), 10);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![gone, live]));
    assert_eq!(acked(&planner, &world.peer, 7), (Some(1), Some(3)));

    let spec = world.spec(Vec::new());
    let (mut restored, _) =
        Planner::restore(world.config(), world.local.clone(), &spec, planner.state());
    assert_eq!(acked(&restored, &world.peer, 7), (Some(1), Some(3)));

    // Full scan on an empty disk confirms the absent tombstone (seq 1) and starts fetching the
    // live file (seq 2).
    let commands = restored.handle(at(2), full_scan(Vec::new()));
    assert_eq!(
        restored.entry(&path("gone.txt")).unwrap().local,
        syncroh_core::index::LocalState::Present
    );
    assert_eq!(acked(&restored, &world.peer, 7), (Some(2), Some(3)));
    complete(&mut restored, 3, commands);
    assert_eq!(acked(&restored, &world.peer, 7), (Some(3), Some(3)));

    // After an index reset, a pulled directory tombstone stays uncommitted through Pulling and
    // stays uncommitted once the post-reset scan finds a synced child on disk blocking the delete.
    let mut nas = world.build(world.config(), Arc::new(key(4, "device")));
    nas.handle(at(0), Event::IndexReset { epoch: 2 });
    let del_dir = FileRecord {
        kind: Kind::Dir,
        ..record(&world.desk, "d", None, 10)
    };
    let live_child = record(&world.peer, "d/x.txt", Some(9), 10);
    nas.handle(at(1), batch_in(&world, &world.desk, 1, 1, vec![del_dir]));
    nas.handle(at(1), batch_in(&world, &world.peer, 1, 1, vec![live_child]));
    nas.handle(at(2), Event::PullDone { answered: 1 });
    assert_eq!(acked(&nas, &world.desk, 1), (Some(1), Some(2)));
    assert_eq!(acked(&nas, &world.peer, 1), (Some(1), Some(2)));
    nas.handle(at(3), full_scan(vec![dir("d", 10), file("d/x.txt", 9, 10)]));
    assert_eq!(acked(&nas, &world.peer, 1), (Some(2), Some(2)));
    assert_eq!(acked(&nas, &world.desk, 1), (Some(1), Some(2)));
}

/// A send-only device holds incoming records out of sync and does not acknowledge them.
#[test]
fn records_held_out_of_sync_are_not_acknowledged() {
    let world = World::new();
    let mut spec = world.spec(Vec::new());
    let me = world.local.public().fingerprint();
    spec.folders.get_mut(FOLDER).unwrap().send_only.insert(me);
    let mut planner = Planner::new(world.config(), world.local.clone(), &spec);
    planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    let theirs = record(&world.peer, "a.jpg", Some(2), 20);
    let elsewhere = record(&world.peer, "b.jpg", Some(3), 20);
    planner.handle(
        at(1),
        batch(&world, &world.peer, 1, vec![theirs, elsewhere]),
    );
    assert_eq!(planner.out_of_sync().count(), 2);
    assert_eq!(acked(&planner, &world.peer, 7), (Some(1), Some(3)));
}

/// An index reset starts a new epoch, whose acknowledgements start over.
#[test]
fn reset_starts_acknowledging_again_in_the_new_epoch() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let commands = planner.handle(
        at(1),
        batch(
            &world,
            &world.peer,
            1,
            vec![record(&world.peer, "a.jpg", Some(1), 10)],
        ),
    );
    complete(&mut planner, 2, commands);
    assert_eq!(acked(&planner, &world.peer, 7), (Some(2), Some(2)));
    planner.handle(at(3), Event::IndexReset { epoch: 9 });
    assert_eq!(planner.epoch(), 9);
    assert_eq!(acked(&planner, &world.peer, 7), (None, None));
}
