// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Send-only folders (plan M2 decisions 19 to 21): `local` is send-only and keeps its own
//! version; `peer` is an ordinary device.

mod planner_support;

use planner_support::*;
use syncroh_core::index::VectorOrder;

fn send_only_spec(world: &World) -> EffectiveSpec {
    let mut spec = world.spec(Vec::new());
    let folder = spec.folders.get_mut(FOLDER).unwrap();
    folder.send_only.insert(world.local.public().fingerprint());
    spec
}

fn send_only(world: &World, guard: GuardSettings) -> Planner {
    let config = PlannerConfig {
        guard,
        ..world.config()
    };
    Planner::new(config, world.local.clone(), &send_only_spec(world))
}

fn peer(world: &World) -> Planner {
    Planner::new(
        world.config(),
        Arc::new(key(3, "device")),
        &send_only_spec(world),
    )
}

fn small_guard() -> GuardSettings {
    GuardSettings {
        percent: 50,
        min_files: 3,
        window: Duration::from_secs(600),
    }
}

fn batches(commands: &[Command]) -> Vec<SignedBatch> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::SendBatch(batch) => Some(batch.clone()),
            _ => None,
        })
        .collect()
}

fn sent(commands: &[Command]) -> Vec<FileRecord> {
    batches(commands)
        .into_iter()
        .flat_map(|batch| batch.records)
        .collect()
}

fn listed(planner: &Planner) -> Vec<String> {
    planner.out_of_sync().map(ToString::to_string).collect()
}

/// Answers `commands` as a disk where every step succeeds and every fetch completes, until
/// the planner asks for nothing more. Returns every command it saw.
fn drive(planner: &mut Planner, seconds: u64, commands: Vec<Command>) -> Vec<Command> {
    let mut seen = Vec::new();
    let mut queue = commands;
    while !queue.is_empty() {
        let mut next = Vec::new();
        for command in queue {
            let event = match &command {
                Command::RequestBlocks(request) => Some(Event::BlocksReady {
                    content: request.content,
                }),
                Command::Replace(plan) => Some(Event::Applied {
                    path: plan.record.path.clone(),
                }),
                Command::MoveToTrash(plan) => Some(Event::Applied {
                    path: plan.path.clone(),
                }),
                Command::SetMetadata(plan) => Some(Event::Applied {
                    path: plan.path.clone(),
                }),
                _ => None,
            };
            if let Some(event) = event {
                next.extend(planner.handle(at(seconds), event));
            }
            seen.push(command);
        }
        queue = next;
    }
    seen
}

/// Hands `from`'s batches in `commands` to `to` and runs what follows.
fn deliver(to: &mut Planner, seconds: u64, commands: &[Command]) -> Vec<Command> {
    let mut seen = Vec::new();
    for batch in batches(commands) {
        let commands = to.handle(at(seconds), Event::RemoteBatch(batch));
        seen.extend(drive(to, seconds, commands));
    }
    seen
}

/// `local` publishes `a.jpg` with content 1 and `peer` applies it.
fn shared_file(world: &World, guard: GuardSettings) -> (Planner, Planner, FileRecord) {
    let mut local = send_only(world, guard);
    let mut peer = peer(world);
    let first = local.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)]));
    peer.handle(at(1), full_scan(Vec::new()));
    deliver(&mut peer, 2, &first);
    assert_eq!(
        peer.entry(&path("a.jpg")).unwrap().record.content,
        Some(hash(1))
    );
    let published = sent(&first).remove(0);
    (local, peer, published)
}

#[test]
fn incoming_edits_are_not_applied_and_are_listed() {
    let world = World::new();
    let mut local = send_only(&world, small_guard());
    let scanned = vec![
        file("a.jpg", 1, 10),
        file("c.jpg", 4, 10),
        file("d.jpg", 5, 10),
        file("e.jpg", 6, 10),
    ];
    let first = sent(&local.handle(at(0), full_scan(scanned)));
    let mut records = vec![
        edit(&world.peer, &first[0], Some(2), 20, 5),
        record(&world.peer, "b.jpg", Some(3), 20),
    ];
    // Incoming deletes are not applied, so the delete guard does not count them.
    records.extend(
        first[1..]
            .iter()
            .map(|own| edit(&world.peer, own, None, 20, 5)),
    );
    let commands = local.handle(at(10), batch(&world, &world.peer, 1, records));

    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert!(sent(&commands).is_empty(), "{commands:?}");
    assert!(local.delete_guard_paused().is_none());
    assert_eq!(
        listed(&local),
        ["a.jpg", "b.jpg", "c.jpg", "d.jpg", "e.jpg"]
    );
    assert_eq!(local.entry(&path("a.jpg")).unwrap().record, first[0]);
    assert!(local.entry(&path("b.jpg")).is_none());

    // The held records survive a restart.
    let (restored, _) = Planner::restore(
        world.config(),
        world.local.clone(),
        &send_only_spec(&world),
        local.state(),
    );
    assert_eq!(listed(&restored), listed(&local));
}

#[test]
fn identical_content_adopts_the_version() {
    let world = World::new();
    let mut local = send_only(&world, GuardSettings::default());
    let first = sent(&local.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    ));

    let same = edit(&world.peer, &first[0], Some(1), 10, 5);
    let same_but_touched = edit(&world.peer, &first[1], Some(2), 50, 5);
    let commands = local.handle(
        at(10),
        batch(
            &world,
            &world.peer,
            1,
            vec![same.clone(), same_but_touched.clone()],
        ),
    );

    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert!(listed(&local).is_empty());
    assert_eq!(
        local.entry(&path("a.jpg")).unwrap().record.version,
        same.version
    );
    // Only the mtime differs: the version is adopted, the disk keeps its mtime, and nothing
    // is published.
    assert!(sent(&commands).is_empty(), "{commands:?}");
    let touched = &local.entry(&path("b.jpg")).unwrap().record;
    assert_eq!(touched.version, same_but_touched.version);
    assert_eq!(touched.mtime_ns, 10 * SECOND);
}

/// A local edit over a remote version this device never applied is concurrent with it, so the
/// peer keeps both: nothing is lost.
#[test]
fn local_edit_over_an_unapplied_version_is_a_conflict_elsewhere() {
    let world = World::new();
    let (mut local, mut peer, _) = shared_file(&world, GuardSettings::default());
    let peer_edit = peer.handle(at(3), full_scan(vec![file("a.jpg", 2, 20)]));
    let peer_record = sent(&peer_edit).remove(0);
    assert!(
        deliver(&mut local, 4, &peer_edit)
            .iter()
            .all(|c| !touches_disk(c))
    );
    assert_eq!(listed(&local), ["a.jpg"]);

    let local_edit = local.handle(at(5), full_scan(vec![file("a.jpg", 3, 30)]));
    let local_record = sent(&local_edit).remove(0);
    assert_eq!(
        local_record.version.compare(&peer_record.version),
        VectorOrder::Concurrent
    );

    let seen = deliver(&mut peer, 6, &local_edit);
    let mut kept = BTreeSet::new();
    kept.extend(peer.entry(&path("a.jpg")).unwrap().record.content);
    for plan in replaces(&seen) {
        if plan.record.path.as_str().starts_with("a.syncroh-conflict-") {
            kept.extend(plan.record.content);
        }
        if plan.record.path == path("a.jpg") && matches!(plan.old, OldFile::ConflictCopy(_)) {
            kept.insert(hash(2));
        }
    }
    assert_eq!(kept, BTreeSet::from([hash(2), hash(3)]), "{seen:?}");
}

#[test]
fn override_supersedes_on_the_other_device() {
    let world = World::new();
    let (mut local, mut peer, _) = shared_file(&world, GuardSettings::default());
    let peer_edit = peer.handle(at(3), full_scan(vec![file("a.jpg", 2, 20)]));
    let peer_record = sent(&peer_edit).remove(0);
    deliver(&mut local, 4, &peer_edit);

    let commands = local.handle(at(5), Event::Override);
    let pushed = sent(&commands);
    assert_eq!(pushed.len(), 1, "{commands:?}");
    assert_eq!(pushed[0].content, Some(hash(1)));
    assert_eq!(
        pushed[0].version.compare(&peer_record.version),
        VectorOrder::Greater
    );
    assert!(listed(&local).is_empty());

    let seen = deliver(&mut peer, 6, &commands);
    let placed = replaces(&seen);
    assert_eq!(placed.len(), 1, "{seen:?}");
    assert_eq!(placed[0].record.content, Some(hash(1)));
    assert_eq!(placed[0].old, OldFile::Trash);
    assert_eq!(
        peer.entry(&path("a.jpg")).unwrap().record.content,
        Some(hash(1))
    );
}

/// Paths this device does not have are deleted by an override, counted by the delete guard
/// as local deletes.
#[test]
fn override_deletes_remote_only_paths_through_the_guard() {
    let world = World::new();
    let (mut local, mut peer, _) = shared_file(&world, small_guard());
    let names = ["b.jpg", "c.jpg", "d.jpg", "e.jpg"];
    let files = std::iter::once(file("a.jpg", 1, 10))
        .chain(
            names
                .iter()
                .zip(2..)
                .map(|(name, content)| file(name, content, 20)),
        )
        .collect();
    let peer_new = peer.handle(at(3), full_scan(files));
    deliver(&mut local, 4, &peer_new);
    assert_eq!(listed(&local), names);

    let commands = local.handle(at(5), Event::Override);
    assert!(
        commands.contains(&Command::PauseFolder(PauseReason::DeleteGuard(
            DeleteSource::Local
        ))),
        "{commands:?}"
    );
    assert!(sent(&commands).is_empty());
    let held: Vec<String> = local.held_deletes().map(ToString::to_string).collect();
    assert_eq!(held, names);

    let commands = local.handle(at(6), Event::GuardConfirmed);
    let tombstones = sent(&commands);
    assert_eq!(tombstones.len(), names.len(), "{commands:?}");
    assert!(tombstones.iter().all(|record| record.deleted));
    assert!(listed(&local).is_empty());
    let seen = deliver(&mut peer, 7, &commands);
    let trashed = trashed(&seen);
    assert_eq!(trashed, names, "{seen:?}");
}

#[test]
fn override_of_one_remote_only_path_deletes_it_at_once() {
    let world = World::new();
    let (mut local, mut peer, _) = shared_file(&world, GuardSettings::default());
    let peer_new = peer.handle(
        at(3),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 20)]),
    );
    deliver(&mut local, 4, &peer_new);

    let commands = local.handle(at(5), Event::Override);
    assert_eq!(sent_paths(&commands), [("b.jpg".to_owned(), true)]);
    assert!(local.delete_guard_paused().is_none());
}

/// Decision 21: after an index reset the device pulls the cluster's index and applies none
/// of it; what differs stays out of sync, what is the same is adopted, and only files the
/// cluster never had are sent.
#[test]
fn reset_pulls_without_applying() {
    let world = World::new();
    let mut local = send_only(&world, GuardSettings::default());
    local.handle(at(0), Event::IndexReset { epoch: 2 });
    let cluster = vec![
        record(&world.peer, "a.jpg", Some(2), 10),
        record(&world.peer, "b.jpg", Some(3), 10),
        record(&world.peer, "c.jpg", Some(4), 10),
        record(&world.peer, "x.jpg", None, 10),
    ];
    let commands = local.handle(at(1), batch(&world, &world.peer, 1, cluster.clone()));
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    let commands = local.handle(at(2), Event::PullDone { answered: 1 });
    assert_eq!(commands, [Command::Rescan(ScanScope::Full)]);

    let scanned = vec![
        file("a.jpg", 1, 10),
        file("c.jpg", 4, 10),
        file("x.jpg", 5, 10),
        file("y.jpg", 7, 10),
    ];
    let commands = local.handle(at(3), full_scan(scanned));
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert_eq!(sent_paths(&commands), [("y.jpg".to_owned(), false)]);
    assert_eq!(listed(&local), ["a.jpg", "b.jpg", "x.jpg"]);
    let adopted = &local.entry(&path("c.jpg")).unwrap().record;
    assert_eq!(adopted.version, cluster[2].version);

    // An override pushes the local versions.
    let commands = local.handle(at(4), Event::Override);
    let mut pushed = sent(&commands);
    pushed.sort_by(|a, b| a.path.cmp(&b.path));
    let paths: Vec<(&str, bool)> = pushed
        .iter()
        .map(|record| (record.path.as_str(), record.deleted))
        .collect();
    assert_eq!(paths, [("a.jpg", false), ("b.jpg", true), ("x.jpg", false)]);
    for (record, cluster) in pushed.iter().zip([&cluster[0], &cluster[1], &cluster[3]]) {
        assert_eq!(
            record.version.compare(&cluster.version),
            VectorOrder::Greater
        );
    }
}

#[test]
fn leaving_send_only_merges_the_held_records() {
    let world = World::new();
    let mut local = send_only(&world, GuardSettings::default());
    let first = sent(&local.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)])));
    let records = vec![
        edit(&world.peer, &first[0], Some(2), 20, 5),
        record(&world.peer, "b.jpg", Some(3), 20),
    ];
    local.handle(at(1), batch(&world, &world.peer, 1, records));
    assert_eq!(listed(&local), ["a.jpg", "b.jpg"]);

    let commands = local.handle(at(2), Event::SpecChanged(world.spec(Vec::new())));
    let mut wanted = fetched(&commands);
    wanted.sort();
    assert_eq!(
        wanted,
        [("a.jpg".to_owned(), hash(2)), ("b.jpg".to_owned(), hash(3))]
    );
    assert!(listed(&local).is_empty());
}

/// A device that becomes send-only holds what arrives from then on.
#[test]
fn becoming_send_only_holds_from_then_on() {
    let world = World::new();
    let mut local = world.planner();
    let first = sent(&local.handle(at(0), full_scan(vec![file("a.jpg", 1, 10)])));
    local.handle(at(1), Event::SpecChanged(send_only_spec(&world)));
    let commands = local.handle(
        at(2),
        batch(
            &world,
            &world.peer,
            1,
            vec![edit(&world.peer, &first[0], Some(2), 20, 5)],
        ),
    );
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert_eq!(listed(&local), ["a.jpg"]);
}

/// After a reset, a file whose only cluster record is this device's own from before the reset
/// stays out of sync until an override; and once the device stops being send-only, the reset's
/// rules apply (decision 62): the cluster's version takes the path and the local file becomes
/// a conflict copy.
#[test]
fn unpublished_file_after_a_reset_stays_listed_then_follows_the_reset_rules() {
    let world = World::new();
    let mut local = send_only(&world, GuardSettings::default());
    local.handle(at(0), Event::IndexReset { epoch: 2 });
    let own_before = record(&world.local, "a.jpg", Some(2), 10);
    local.handle(
        at(1),
        batch_in(&world, &world.local, 1, 1, vec![own_before.clone()]),
    );
    local.handle(at(2), Event::PullDone { answered: 1 });
    let commands = local.handle(at(3), full_scan(vec![file("a.jpg", 1, 10)]));
    assert!(sent(&commands).is_empty(), "{commands:?}");
    assert_eq!(listed(&local), ["a.jpg"]);

    let commands = local.handle(at(4), Event::SpecChanged(world.spec(Vec::new())));
    assert_eq!(
        commands,
        [Command::Rescan(ScanScope::Paths(vec![path("a.jpg")]))]
    );
    let commands = local.handle(at(5), scan_of(&["a.jpg"], vec![file("a.jpg", 1, 10)]));
    let fetched = fetched(&commands);
    assert_eq!(fetched, [("a.jpg".to_owned(), hash(2))], "{commands:?}");
    let commands = local.handle(at(6), Event::BlocksReady { content: hash(2) });
    let placed = replaces(&commands);
    assert_eq!(placed.len(), 1, "{commands:?}");
    assert!(
        matches!(placed[0].old, OldFile::ConflictCopy(_)),
        "{commands:?}"
    );
}

/// An override never deletes a name this device cannot hold (decision 18), and a delete over
/// deletes waits while the guard holds others.
#[test]
fn override_leaves_names_this_device_cannot_hold() {
    let world = World::new();
    let config = PlannerConfig {
        target: Target {
            case_insensitive: true,
            windows_names: true,
            ..Target::default()
        },
        ..world.config()
    };
    let mut local = Planner::new(config, world.local.clone(), &send_only_spec(&world));
    local.handle(at(0), full_scan(vec![file("b.jpg", 1, 10)]));
    let records = vec![
        record(&world.peer, "aux.txt", Some(2), 10),
        record(&world.peer, "B.jpg", Some(3), 10),
    ];
    local.handle(at(1), batch(&world, &world.peer, 1, records));
    assert_eq!(listed(&local), ["B.jpg", "aux.txt"]);

    let commands = local.handle(at(2), Event::Override);
    assert!(sent(&commands).is_empty(), "{commands:?}");
    assert_eq!(listed(&local), ["B.jpg", "aux.txt"]);
}

/// As above, but the spec stops making the device send-only while it is down: restoring
/// under the new spec follows the same rules, so the local file becomes a conflict copy.
#[test]
fn unpublished_file_restored_after_leaving_send_only_follows_the_reset_rules() {
    let world = World::new();
    let mut local = send_only(&world, GuardSettings::default());
    local.handle(at(0), Event::IndexReset { epoch: 2 });
    let own_before = record(&world.local, "a.jpg", Some(2), 10);
    local.handle(
        at(1),
        batch_in(&world, &world.local, 1, 1, vec![own_before.clone()]),
    );
    local.handle(at(2), Event::PullDone { answered: 1 });
    let commands = local.handle(at(3), full_scan(vec![file("a.jpg", 1, 10)]));
    assert!(sent(&commands).is_empty(), "{commands:?}");
    assert_eq!(listed(&local), ["a.jpg"]);

    let state = local.state();
    let (mut local, commands) = Planner::restore(
        world.config(),
        world.local.clone(),
        &world.spec(Vec::new()),
        state,
    );
    let mut all = drive(&mut local, 4, commands);
    let commands = local.handle(at(5), full_scan(vec![file("a.jpg", 1, 10)]));
    all.extend(drive(&mut local, 5, commands));
    let placed = replaces(&all);
    assert_eq!(placed.len(), 1, "{all:?}");
    assert!(matches!(placed[0].old, OldFile::ConflictCopy(_)), "{all:?}");
    assert!(listed(&local).is_empty());
}

/// A device that becomes send-only while it is down holds the records it had not pulled yet,
/// as [`becoming_send_only_holds_from_then_on`] does live.
#[test]
fn becoming_send_only_while_down_holds_what_was_not_pulled() {
    let world = World::new();
    let mut local = world.planner();
    let commands = local.handle(
        at(0),
        batch(
            &world,
            &world.peer,
            1,
            vec![record(&world.peer, "b.jpg", Some(3), 10)],
        ),
    );
    assert!(!commands.iter().any(touches_disk), "{commands:?}");

    let state = local.state();
    let (mut local, commands) = Planner::restore(
        world.config(),
        world.local.clone(),
        &send_only_spec(&world),
        state,
    );
    let mut all = drive(&mut local, 1, commands);
    let commands = local.handle(at(2), full_scan(Vec::new()));
    all.extend(drive(&mut local, 2, commands));
    assert!(fetched(&all).is_empty(), "{all:?}");
    assert!(!all.iter().any(touches_disk), "{all:?}");
    assert_eq!(listed(&local), ["b.jpg"]);
}
