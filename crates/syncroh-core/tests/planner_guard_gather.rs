// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Local deletes are gathered and judged together (M3 decision 22): one `rm -r` that reaches
//! the planner as several scans trips the delete guard as a whole, instead of sending a first
//! part under the threshold.

mod planner_support;

use planner_support::*;

const LOCAL_PAUSE: Command = Command::PauseFolder(PauseReason::DeleteGuard(DeleteSource::Local));

fn names(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("f{index:03}.jpg")).collect()
}

fn files(names: &[String]) -> Vec<ScannedFile> {
    names.iter().map(|name| file(name, 1, 10)).collect()
}

fn millis(seconds: u64, millis: u64) -> Duration {
    at(seconds) + Duration::from_millis(millis)
}

/// A planner that synced 200 files.
fn synced(world: &World, all: &[String]) -> Planner {
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(files(all)));
    planner
}

/// A scan of `deleted` that finds none of them.
fn gone(deleted: &[String]) -> Event {
    let paths: Vec<&str> = deleted.iter().map(String::as_str).collect();
    scan_of(&paths, Vec::new())
}

fn sent_deletes(commands: &[Command]) -> usize {
    sent_paths(commands)
        .iter()
        .filter(|(_, deleted)| *deleted)
        .count()
}

/// 150 of 200 files deleted with one `rm -r` that the watcher split into a scan of 50 and a
/// scan of 100 within the quiet period: the guard judges all 150 at once, so it pauses holding
/// every one and sends none.
#[test]
fn split_mass_delete_pauses_with_every_delete_held() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);

    let first = planner.handle(at(60), gone(&all[..50]));
    assert_eq!(sent_deletes(&first), 0, "{first:?}");
    assert!(!first.contains(&LOCAL_PAUSE), "{first:?}");
    let second = planner.handle(millis(61, 500), gone(&all[50..150]));
    assert_eq!(sent_deletes(&second), 0, "{second:?}");

    let quiet = planner.handle(millis(63, 500), Event::Tick);
    assert!(quiet.contains(&LOCAL_PAUSE), "{quiet:?}");
    assert_eq!(sent_deletes(&quiet), 0, "{quiet:?}");
    assert_eq!(planner.held_deletes().count(), 150);
    assert_eq!(planner.delete_guard_paused(), Some(DeleteSource::Local));
}

/// A delete under the threshold is sent once the folder has had no new local deletes for the
/// quiet period, not before.
#[test]
fn small_delete_is_sent_after_the_quiet_period() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);

    let scanned = planner.handle(at(60), gone(&all[..5]));
    assert_eq!(sent_deletes(&scanned), 0, "{scanned:?}");
    assert_eq!(planner.wake_at(), Some(at(62)));
    let early = planner.handle(millis(61, 900), Event::Tick);
    assert_eq!(sent_deletes(&early), 0, "{early:?}");

    let quiet = planner.handle(at(62), Event::Tick);
    assert_eq!(sent_deletes(&quiet), 5, "{quiet:?}");
    assert_eq!(planner.wake_at(), None);
    assert_eq!(planner.delete_guard_paused(), None);
    for name in &all[..5] {
        assert!(planner.entry(&path(name)).unwrap().record.deleted, "{name}");
    }
}

/// Deletes that keep arriving every second never leave a quiet period, so the guard judges
/// them 10 s after the first one.
#[test]
fn steady_stream_of_deletes_is_judged_by_ten_seconds() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);

    for second in 0..10 {
        let commands = planner.handle(at(60 + second), gone(&all[second as usize..][..1]));
        assert_eq!(sent_deletes(&commands), 0, "second {second}: {commands:?}");
    }
    assert_eq!(planner.wake_at(), Some(at(70)));
    let commands = planner.handle(at(70), Event::Tick);
    assert_eq!(sent_deletes(&commands), 10, "{commands:?}");
}

/// A file deleted and written back within the quiet period was never gone for the cluster: no
/// delete is sent, and nothing else is.
#[test]
fn file_back_before_the_quiet_period_ends_sends_nothing() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);

    planner.handle(at(60), gone(&all[..3]));
    let back = planner.handle(at(61), scan_of(&[&all[0]], files(&all[..1])));
    assert!(sent_paths(&back).is_empty(), "{back:?}");
    let quiet = planner.handle(at(64), Event::Tick);
    let mut sent = sent_paths(&quiet);
    sent.sort();
    assert_eq!(
        sent,
        vec![(all[1].clone(), true), (all[2].clone(), true)],
        "{quiet:?}"
    );
    assert!(!planner.entry(&path(&all[0])).unwrap().record.deleted);
}

/// Gathered deletes are not saved: a restart before they are judged forgets them, and the full
/// scan after it finds the files missing again.
#[test]
fn restart_before_the_judgement_finds_the_deletes_again() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    let before = planner.state();

    planner.handle(at(60), gone(&all[..150]));
    let state = planner.state();
    assert_eq!(state, before, "gathered deletes changed the saved state");
    assert!(state.held_local_deletes.is_empty());

    let (mut restored, commands) = Planner::restore(
        world.config(),
        world.local.clone(),
        &world.spec(Vec::new()),
        state,
    );
    assert_eq!(commands, vec![Command::Rescan(ScanScope::Full)]);
    assert_eq!(restored.wake_at(), None);
    let scanned = restored.handle(at(61), full_scan(files(&all[150..])));
    assert_eq!(sent_deletes(&scanned), 0, "{scanned:?}");
    let quiet = restored.handle(at(63), Event::Tick);
    assert!(quiet.contains(&LOCAL_PAUSE), "{quiet:?}");
    assert_eq!(restored.held_deletes().count(), 150);
}

/// Confirming a split mass delete sends all of it; nothing is left to send afterwards.
#[test]
fn confirming_a_split_mass_delete_sends_all_of_it() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    planner.handle(at(60), gone(&all[..50]));
    planner.handle(at(61), gone(&all[50..150]));
    planner.handle(at(63), Event::Tick);

    let confirmed = planner.handle(at(70), Event::GuardConfirmed);
    assert_eq!(sent_deletes(&confirmed), 150, "{confirmed:?}");
    assert_eq!(planner.delete_guard_paused(), None);
    let later = planner.handle(at(80), full_scan(files(&all[150..])));
    assert!(sent_paths(&later).is_empty(), "{later:?}");
    assert_eq!(planner.wake_at(), None);
}

/// Rejecting a split mass delete brings all of it back from peers and sends no delete.
#[test]
fn rejecting_a_split_mass_delete_pulls_all_of_it_back() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    planner.handle(at(60), gone(&all[..50]));
    planner.handle(at(61), gone(&all[50..150]));
    planner.handle(at(63), Event::Tick);

    let rejected = planner.handle(at(70), Event::GuardRejected);
    assert_eq!(sent_deletes(&rejected), 0, "{rejected:?}");
    assert!(
        rejected.iter().any(|command| matches!(
            command,
            Command::Rescan(ScanScope::Paths(paths)) if paths.len() == 150
        )),
        "{rejected:?}"
    );
    let rescanned = planner.handle(at(71), gone(&all[..150]));
    assert!(sent_paths(&rescanned).is_empty(), "{rescanned:?}");
    assert_eq!(fetched(&rescanned).len(), 150);
    let quiet = planner.handle(at(80), Event::Tick);
    assert!(sent_paths(&quiet).is_empty(), "{quiet:?}");
}

/// Incoming deletes that trip the guard while local deletes are gathered pause the folder, and
/// the gathered deletes are held with them: once tripped, every delete waits for the user.
#[test]
fn incoming_trip_holds_the_gathered_deletes_too() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    planner.handle(at(60), gone(&all[..5]));

    let tombstones: Vec<FileRecord> = all[50..200]
        .iter()
        .map(|name| {
            let base = planner.entry(&path(name)).unwrap().record.clone();
            edit(&world.peer, &base, None, 20, 20)
        })
        .collect();
    let commands = planner.handle(at(61), batch(&world, &world.peer, 1, tombstones));
    assert!(
        commands.contains(&Command::PauseFolder(PauseReason::DeleteGuard(
            DeleteSource::Incoming
        ))),
        "{commands:?}"
    );
    assert_eq!(planner.held_deletes().count(), 155);
    assert_eq!(planner.wake_at(), None);
    let quiet = planner.handle(at(70), Event::Tick);
    assert_eq!(sent_deletes(&quiet), 0, "{quiet:?}");

    let confirmed = planner.handle(at(80), Event::GuardConfirmed);
    assert_eq!(sent_deletes(&confirmed), 5, "{confirmed:?}");
}

/// A remote record for a path whose local delete is gathered waits for the judgement, then
/// merges against the delete sent, as when local deletes went out at once: a concurrent edit
/// wins and the file is fetched back.
#[test]
fn remote_edit_waits_for_the_gathered_delete_and_wins() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    planner.handle(at(60), gone(&all[..1]));

    let base = planner.entry(&path(&all[0])).unwrap().record.clone();
    let remote = edit(&world.peer, &base, Some(2), 61, 61);
    let commands = planner.handle(at(61), batch(&world, &world.peer, 1, vec![remote]));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");

    let quiet = planner.handle(at(70), Event::Tick);
    assert_eq!(
        sent_paths(&quiet),
        vec![(all[0].clone(), true)],
        "{quiet:?}"
    );
    assert_eq!(fetched(&quiet), vec![(all[0].clone(), hash(2))]);
    assert_eq!(planner.wake_at(), None);
}

/// Sweep regression (default seed at 16384 cases): a peer's delete of an older version
/// arrived while this device's user's delete of its newer version was pending, and merged
/// against the newer version, so this device kept fetching back the file its user deleted,
/// which no device had. While the delete is gathered the record waits, and merges with the
/// delete once sent.
#[test]
fn concurrent_remote_delete_waits_for_the_gathered_delete() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    planner.handle(at(60), scan_of(&["a.jpg"], Vec::new()));

    let peer_delete = record(&world.peer, "a.jpg", None, 20);
    let commands = planner.handle(
        at(61),
        batch(&world, &world.peer, 1, vec![peer_delete.clone()]),
    );
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");

    let quiet = planner.handle(at(70), Event::Tick);
    assert!(fetched(&quiet).is_empty(), "{quiet:?}");
    let sent = sent_paths(&quiet);
    assert!(!sent.is_empty(), "{quiet:?}");
    assert!(
        sent.iter().all(|sent| *sent == ("a.jpg".to_owned(), true)),
        "{quiet:?}"
    );
    let entry = planner.entry(&path("a.jpg")).unwrap();
    assert!(entry.record.deleted);
    assert!(peer_delete.version.seen_by(&entry.record.version));
}

/// The same peer delete while the guard holds this device's delete (the folder is paused): the
/// merge keeps the version the user deleted, so nothing is fetched; the held delete stays and,
/// once confirmed, covers the peer's.
#[test]
fn concurrent_remote_delete_keeps_the_held_delete() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    let held = handle_and_judge(&mut planner, at(60), gone(&all[..160]));
    assert!(held.contains(&LOCAL_PAUSE), "{held:?}");

    let peer_delete = record(&world.peer, &all[0], None, 20);
    let commands = planner.handle(
        at(70),
        batch(&world, &world.peer, 1, vec![peer_delete.clone()]),
    );
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert_eq!(planner.held_deletes().count(), 160);

    let confirmed = planner.handle(at(80), Event::GuardConfirmed);
    assert_eq!(sent_deletes(&confirmed), 160, "{confirmed:?}");
    let entry = planner.entry(&path(&all[0])).unwrap();
    assert!(entry.record.deleted);
    assert!(peer_delete.version.seen_by(&entry.record.version));
}

/// Review finding: the wall clock set back 300 ms while the first part of a split `rm -r` is
/// gathered. The next tick restarts the gathering at the new time instead of judging the first
/// part alone, so the second part still joins it and the guard pauses holding all 150.
#[test]
fn clock_set_back_restarts_the_gathering() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);

    let first = planner.handle(millis(60, 500), gone(&all[..50]));
    assert_eq!(sent_deletes(&first), 0, "{first:?}");
    let tick = planner.handle(millis(60, 200), Event::Tick);
    assert_eq!(sent_deletes(&tick), 0, "{tick:?}");
    assert!(!tick.contains(&LOCAL_PAUSE), "{tick:?}");
    assert_eq!(planner.wake_at(), Some(millis(62, 200)));
    let second = planner.handle(at(61), gone(&all[50..150]));
    assert_eq!(sent_deletes(&second), 0, "{second:?}");

    let quiet = planner.handle(at(63), Event::Tick);
    assert!(quiet.contains(&LOCAL_PAUSE), "{quiet:?}");
    assert_eq!(sent_deletes(&quiet), 0, "{quiet:?}");
    assert_eq!(planner.held_deletes().count(), 150);
}

/// Review finding: the node ticked every folder with gathered deletes each second and saved
/// its whole state after every tick, though most ticks changed nothing. A tick is due only when
/// the gathered deletes are, or once the wall clock went back before the last of them.
#[test]
fn tick_is_due_only_when_the_gathered_deletes_are_or_the_clock_went_back() {
    let world = World::new();
    let all = names(200);
    let mut planner = synced(&world, &all);
    assert!(!planner.tick_due(at(60)));

    planner.handle(at(60), gone(&all[..5]));
    assert!(!planner.tick_due(millis(60, 1)));
    assert!(!planner.tick_due(millis(61, 999)));
    assert!(planner.tick_due(at(62)));
    assert!(planner.tick_due(millis(59, 900)));

    let back = planner.handle(millis(59, 900), Event::Tick);
    assert_eq!(sent_deletes(&back), 0, "{back:?}");
    assert!(!planner.tick_due(at(60)));
    assert!(planner.tick_due(millis(61, 900)));
}
