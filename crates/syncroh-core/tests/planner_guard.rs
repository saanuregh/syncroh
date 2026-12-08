// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Leaving a delete guard pause other than by confirming: the held deletes all go away, or the
//! user rejects them.

mod planner_support;

use planner_support::*;
use syncroh_core::index::VectorOrder;

fn names(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("f{index:03}.jpg")).collect()
}

fn files(names: &[String]) -> Vec<ScannedFile> {
    names.iter().map(|name| file(name, 1, 10)).collect()
}

/// 200 files, then a scan that sees only the last 40: 160 deletes trip the guard.
fn tripped_by_local_deletes(world: &World, all: &[String]) -> Planner {
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(files(all)));
    let commands = handle_and_judge(&mut planner, at(60), full_scan(files(&all[160..])));
    assert!(
        commands.contains(&Command::PauseFolder(PauseReason::DeleteGuard(
            DeleteSource::Local
        ))),
        "{commands:?}"
    );
    assert_eq!(planner.held_deletes().count(), 160);
    planner
}

/// The files come back on disk before anyone confirms: nothing is held any more, so the guard
/// lets go and the next delete is sent without a confirmation.
#[test]
fn pause_lifts_when_every_held_delete_is_gone() {
    let world = World::new();
    let all = names(200);
    let mut planner = tripped_by_local_deletes(&world, &all);

    let commands = planner.handle(at(70), full_scan(files(&all)));
    assert_eq!(planner.held_deletes().count(), 0);
    assert_eq!(planner.delete_guard_paused(), None);
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");

    let commands = handle_and_judge(&mut planner, at(80), full_scan(files(&all[1..])));
    assert_eq!(sent_paths(&commands), vec![(all[0].clone(), true)]);
}

/// Rejecting held local deletes brings the files back from peers: the next scan pulls them,
/// and no delete is ever sent.
#[test]
fn rejecting_local_deletes_pulls_the_files_back() {
    let world = World::new();
    let all = names(200);
    let mut planner = tripped_by_local_deletes(&world, &all);

    let commands = planner.handle(at(70), Event::GuardRejected);
    assert_eq!(planner.held_deletes().count(), 0);
    assert_eq!(planner.delete_guard_paused(), None);
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    assert!(
        commands.iter().any(|command| matches!(
            command,
            Command::Rescan(ScanScope::Paths(paths)) if paths.len() == 160
        )),
        "{commands:?}"
    );

    let deleted: Vec<&str> = all[..160].iter().map(String::as_str).collect();
    let commands = handle_and_judge(&mut planner, at(71), scan_of(&deleted, Vec::new()));
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    let mut pulled: Vec<String> = fetched(&commands)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    pulled.sort();
    assert_eq!(pulled, all[..160].to_vec());
}

/// Rejecting held incoming deletes keeps the files here and sends them back: this device
/// publishes each file again, over the delete, so its peers fetch it.
#[test]
fn rejecting_incoming_deletes_republishes_the_files() {
    let world = World::new();
    let all = names(200);
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(files(&all)));
    let tombstones: Vec<FileRecord> = all[..150]
        .iter()
        .map(|name| {
            let base = planner.entry(&path(name)).unwrap().record.clone();
            edit(&world.peer, &base, None, 20, 20)
        })
        .collect();
    let commands = planner.handle(at(20), batch(&world, &world.peer, 1, tombstones.clone()));
    assert!(
        commands.contains(&Command::PauseFolder(PauseReason::DeleteGuard(
            DeleteSource::Incoming
        ))),
        "{commands:?}"
    );
    assert!(trashed(&commands).is_empty());

    let commands = planner.handle(at(30), Event::GuardRejected);
    assert!(trashed(&commands).is_empty(), "{commands:?}");
    assert_eq!(planner.delete_guard_paused(), None);
    let mut sent: Vec<(String, bool)> = sent_paths(&commands);
    sent.sort();
    let expected: Vec<(String, bool)> = all[..150]
        .iter()
        .map(|name| (name.clone(), false))
        .collect();
    assert_eq!(sent, expected);
    for tombstone in &tombstones {
        let entry = planner.entry(&tombstone.path).unwrap();
        assert!(!entry.record.deleted);
        assert_eq!(
            entry.record.version.compare(&tombstone.version),
            VectorOrder::Greater,
            "{}",
            tombstone.path
        );
    }
}

/// Sweep regression (seed 1 at 16384 cases): a newer edit from a peer replaced the last held
/// delete, so the pause lifted; applying the edit failed, the next scan saw the file gone, and
/// its delete went out unconfirmed. Only a scan that finds the files back lifts the pause.
#[test]
fn replaced_held_delete_keeps_the_pause() {
    let world = World::new();
    let all = names(200);
    let mut planner = tripped_by_local_deletes(&world, &all);
    let held: Vec<String> = all[..160].to_vec();

    let edits: Vec<FileRecord> = held
        .iter()
        .map(|name| {
            let base = planner.entry(&path(name)).unwrap().record.clone();
            edit(&world.peer, &base, Some(2), 30, 30)
        })
        .collect();
    planner.handle(at(30), batch(&world, &world.peer, 1, edits));
    assert_eq!(planner.held_deletes().count(), 0);
    for name in &held {
        planner.handle(at(31), Event::ApplyFailed { path: path(name) });
    }
    assert!(planner.delete_guard_paused().is_some());

    let paths: Vec<&str> = held.iter().map(String::as_str).collect();
    let commands = handle_and_judge(&mut planner, at(40), scan_of(&paths, Vec::new()));
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    assert!(planner.delete_guard_paused().is_some());
}

/// A held incoming delete whose file this device stops holding before the user rejects it
/// (here the path became ignored) cannot be sent back. The delete is recorded without touching
/// the disk, so this device agrees with its peers instead of keeping a live record they
/// deleted.
#[test]
fn rejected_delete_of_a_file_no_longer_held_is_recorded() {
    let world = World::new();
    let all = names(200);
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(files(&all)));
    let tombstones: Vec<FileRecord> = all[..150]
        .iter()
        .map(|name| {
            let base = planner.entry(&path(name)).unwrap().record.clone();
            edit(&world.peer, &base, None, 20, 20)
        })
        .collect();
    planner.handle(at(20), batch(&world, &world.peer, 1, tombstones));
    assert_eq!(planner.held_deletes().count(), 150);

    let ignored = all[0].clone();
    let matcher = IgnoreMatcher::new(move |path, _| path.as_str() == ignored);
    planner.handle(at(25), Event::IgnoreChanged(matcher));
    let commands = planner.handle(at(30), Event::GuardRejected);
    assert!(trashed(&commands).is_empty(), "{commands:?}");
    assert!(planner.entry(&path(&all[0])).unwrap().record.deleted);
    assert!(!sent_paths(&commands).contains(&(all[0].clone(), false)));
    assert_eq!(sent_paths(&commands).len(), 149);
}
