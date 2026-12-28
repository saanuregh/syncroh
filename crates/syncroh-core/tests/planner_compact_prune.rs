// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Two-phase tombstone pruning for non-publishers, catch-up guards, and `NeedsScan` edge cases.

mod planner_support;

use planner_support::compact::*;
use planner_support::*;
use syncroh_core::index::{BaseInfo, LocalState};

/// `peer` writes `a.jpg` and `b.jpg` in epoch 7, edits `a.jpg`, deletes `b.jpg`, and compacts
/// epoch 7 -> 8 (keeping `a.jpg` live and `b.jpg` deleted).
fn peer_with_base8(world: &World) -> (Planner, Vec<SignedBatch>, SignedBatch) {
    let mut peer = device(world, 3, 7);
    let mut history = Vec::new();
    history.extend(sent(&peer.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    )));
    history.extend(sent(&handle_and_judge(
        &mut peer,
        at(10),
        full_scan(vec![file("a.jpg", 3, 20)]),
    )));
    let base8 = sent(&peer.handle(at(100), Event::Acks(peer_acks(world, 7, 5)))).remove(0);
    (peer, history, base8)
}

/// `peer` creates `files`, deletes them all, compacts epoch 7 -> 8 (keeping the tombstones), and
/// compacts epoch 8 -> 9 (an empty base omitting them); returns every batch in order.
fn peer_prunes_all(world: &World, files: Vec<ScannedFile>) -> Vec<SignedBatch> {
    let count = files.len() as u64;
    let mut peer = device(world, 3, 7);
    let created = sent(&peer.handle(at(0), full_scan(files)));
    let deleted = sent(&handle_and_judge(&mut peer, at(10), full_scan(Vec::new())));
    let base8 =
        sent(&peer.handle(at(20), Event::Acks(peer_acks(world, 7, 1 + 2 * count)))).remove(0);
    let base9 = sent(&peer.handle(at(30), Event::Acks(peer_acks(world, 8, 1 + count)))).remove(0);
    assert_eq!(base9.base.unwrap().records, 0);
    created
        .into_iter()
        .chain(deleted)
        .chain([base8, base9])
        .collect()
}

/// Receive-only `nas` holds back acknowledging `peer`'s base epoch 9 while `b.jpg` is still an
/// orphan tombstone (also across a restart), drops `b.jpg` on `Event::Acks` without waiting for
/// `bases_learned`, and only then acknowledges epoch 9 so writers can drop `b.jpg` afterwards.
#[test]
fn non_publisher_drops_orphan_tombstone_before_acknowledging_base() {
    let world = World::new();
    let (mut peer, history, base8) = peer_with_base8(&world);
    let mut nas = device(&world, 4, 1);
    let commands = nas.handle(at(0), full_scan(Vec::new()));
    complete(&mut nas, 0, commands);
    apply_batches(&mut nas, 1, history.into_iter().chain([base8]));
    let base9 = sent(&peer.handle(at(110), Event::Acks(peer_acks(&world, 8, 3)))).remove(0);
    assert_eq!(base9.epoch, 9);
    assert_eq!(base9.base.unwrap().records, 1);

    let commands = nas.handle(at(111), Event::RemoteBatch(base9));
    complete(&mut nas, 111, commands);
    let b = path("b.jpg");
    assert!(nas.entry(&b).is_some());
    assert_eq!(acked_epoch(&nas, &world.peer, 9), None);

    // Holding back the base survives a restart with zero extra state.
    let spec = world.spec(Vec::new());
    let nas_config = PlannerConfig {
        epoch: 1,
        compact_min_records: 0,
        ..world.config()
    };
    let (mut nas, _) = Planner::restore(nas_config, Arc::new(key(4, "device")), &spec, nas.state());
    let commands = nas.handle(at(112), full_scan(vec![file("a.jpg", 3, 20)]));
    complete(&mut nas, 112, commands);
    assert_eq!(acked_epoch(&nas, &world.peer, 9), None);

    // Even before `desk` has learned epoch 9 (`bases_learned == false`), `nas` drops `b.jpg`
    // once `peer`'s epoch 9 ack arrives, and then acknowledges epoch 9.
    nas.handle(
        at(113),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 2)]),
            ack(&world.local, &[(&world.peer, 9, 2)]),
            ack(&world.desk, &[(&world.peer, 8, 3)]),
        ]),
    );
    assert!(nas.entry(&b).is_none());
    assert_eq!(acked_epoch(&nas, &world.peer, 9), Some(2));
}

/// An empty base (`records: 0`) omitting a tombstone still waits for non-publishers to drop the
/// tombstone before they acknowledge `(author, base_epoch, 1)`.
#[test]
fn empty_base_omitting_tombstone_waits_for_non_publisher_drop() {
    let world = World::new();
    let batches = peer_prunes_all(&world, vec![file("b.jpg", 1, 10)]);

    let mut nas = device(&world, 4, 1);
    let commands = nas.handle(at(0), full_scan(Vec::new()));
    complete(&mut nas, 0, commands);
    apply_batches(&mut nas, 31, batches);
    assert!(nas.entry(&path("b.jpg")).is_some());
    assert_eq!(acked_epoch(&nas, &world.peer, 9), None);

    nas.handle(
        at(32),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 1)]),
            ack(&world.local, &[(&world.peer, 9, 1)]),
            ack(&world.desk, &[(&world.peer, 8, 2)]),
        ]),
    );
    assert!(nas.entry(&path("b.jpg")).is_none());
    assert_eq!(acked_epoch(&nas, &world.peer, 9), Some(1));
}

/// Ignored paths and Windows-invalid names cannot publish live merges either, so their orphan
/// tombstones drop before acknowledging the base that omitted them.
#[test]
fn ignored_or_invalid_tombstone_drops_before_acknowledging_base() {
    let world = World::new();
    let batches = peer_prunes_all(
        &world,
        vec![file("aux.txt", 1, 10), file("skip.tmp", 2, 10)],
    );

    let mut desk_config = world.config();
    desk_config.target.windows_names = true;
    desk_config.is_ignored = IgnoreMatcher::new(|path, _| path.as_str().ends_with(".tmp"));
    let mut desk = world.build(desk_config, Arc::new(key(7, "device")));
    let commands = desk.handle(at(0), full_scan(Vec::new()));
    complete(&mut desk, 0, commands);
    apply_batches(&mut desk, 31, batches);
    assert!(desk.entry(&path("aux.txt")).is_some());
    assert!(desk.entry(&path("skip.tmp")).is_some());
    assert_eq!(acked_epoch(&desk, &world.peer, 9), None);

    desk.handle(
        at(32),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 1)]),
            ack(&world.local, &[(&world.peer, 8, 3)]),
            ack(&world.nas, &[(&world.peer, 8, 3)]),
        ]),
    );
    assert!(desk.entry(&path("aux.txt")).is_none());
    assert!(desk.entry(&path("skip.tmp")).is_none());
    assert_eq!(acked_epoch(&desk, &world.peer, 9), Some(1));
}

/// If a writer holding an orphan tombstone becomes receive-only mid-base-round, `SpecChanged`
/// drops the newly-non-publisher orphan tombstone immediately.
#[test]
fn spec_change_to_receive_only_drops_orphan_tombstone() {
    let world = World::new();
    let (mut peer, history, base8) = peer_with_base8(&world);
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    apply_batches(&mut local, 1, history.into_iter().chain([base8]));

    let base9 = sent(&peer.handle(at(110), Event::Acks(peer_acks(&world, 8, 3)))).remove(0);
    let commands = local.handle(at(111), Event::RemoteBatch(base9));
    complete(&mut local, 111, commands);
    assert_eq!(acked_epoch(&local, &world.peer, 9), Some(2));
    local.handle(
        at(112),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 2)]),
            ack(&world.nas, &[(&world.peer, 9, 2)]),
            ack(&world.desk, &[(&world.peer, 8, 3)]),
        ]),
    );
    assert!(local.entry(&path("b.jpg")).is_some());

    let mut spec = world.spec(Vec::new());
    spec.folders
        .get_mut(FOLDER)
        .unwrap()
        .receive_only
        .insert(fp(&world.local));
    local.handle(at(113), Event::SpecChanged(spec));
    assert!(local.entry(&path("b.jpg")).is_none());
}

/// A receive-only device with a local file on disk at a `NeedsScan` tombstone path (both on
/// initial sync and after un-ignoring an orphan tombstone) settles the tombstone as `Present`
/// under `unsent` instead of leaving it `NeedsScan` and deadlocking acknowledgements/bases.
#[test]
fn non_publisher_local_file_at_needs_scan_tombstone_does_not_deadlock() {
    let world = World::new();
    // Initial sync: `nas` has `a.txt` on disk and receives `peer`'s tombstone before its first scan.
    let mut nas = device(&world, 4, 1);
    let gone = record(&world.peer, "a.txt", None, 10);
    nas.handle(at(1), batch(&world, &world.peer, 1, vec![gone]));
    assert_eq!(acked_epoch(&nas, &world.peer, 7), Some(1));
    nas.handle(at(2), full_scan(vec![file("a.txt", 9, 20)]));
    assert_eq!(
        nas.entry(&path("a.txt")).unwrap().local,
        LocalState::Present
    );
    assert_eq!(acked_epoch(&nas, &world.peer, 7), Some(2));

    // Un-ignore: `nas` holds an ignored orphan tombstone `skip.tmp` while `skip.tmp` is on disk,
    // un-ignores `*.tmp`, and rescans. The tombstone settles as `Present` and drops on `Acks`.
    let batches = peer_prunes_all(&world, vec![file("skip.tmp", 1, 10)]);
    let nas_config = PlannerConfig {
        epoch: 1,
        compact_min_records: 0,
        is_ignored: IgnoreMatcher::new(|path, _| path.as_str().ends_with(".tmp")),
        ..world.config()
    };
    let mut nas = world.build(nas_config, Arc::new(key(4, "device")));
    let commands = nas.handle(at(0), full_scan(vec![file("skip.tmp", 9, 10)]));
    complete(&mut nas, 0, commands);
    apply_batches(&mut nas, 31, batches);
    assert_eq!(acked_epoch(&nas, &world.peer, 9), None);

    nas.handle(at(32), Event::IgnoreChanged(IgnoreMatcher::none()));
    nas.handle(
        at(33),
        scan_of(&["skip.tmp"], vec![file("skip.tmp", 9, 10)]),
    );
    assert_eq!(
        nas.entry(&path("skip.tmp")).unwrap().local,
        LocalState::Present
    );
    nas.handle(
        at(34),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 1)]),
            ack(&world.local, &[(&world.peer, 8, 2)]),
            ack(&world.desk, &[(&world.peer, 8, 2)]),
        ]),
    );
    assert!(nas.entry(&path("skip.tmp")).is_none());
    assert_eq!(acked_epoch(&nas, &world.peer, 9), Some(1));
}

/// An author must not omit a tombstone from its base while it has not caught up to another
/// author's unreplaced epoch that may still serve a live version the tombstone replaced.
#[test]
fn author_does_not_prune_tombstone_while_behind_another_authors_epoch() {
    let world = World::new();
    let v1 = record(&world.desk, "b.jpg", Some(1), 5);
    let v2 = edit(&world.local, &v1, Some(2), 10, 10);

    // `peer` receives `local`'s edit (without `desk` epoch 5) and deletes `b.jpg` in epoch 7.
    let mut peer = device(&world, 3, 7);
    let commands = peer.handle(at(0), full_scan(Vec::new()));
    complete(&mut peer, 0, commands);
    let commands = peer.handle(at(1), batch_in(&world, &world.local, 1, 1, vec![v2]));
    complete(&mut peer, 1, commands);
    let del = sent(&handle_and_judge(&mut peer, at(20), full_scan(Vec::new())));
    assert_eq!(del.len(), 1);

    // `local` compacts epoch 1 -> 2 omitting `v2`, so `peer.sources["b.jpg"]` holds only `(peer, 7)`.
    let local_base2 = SignedBatch::sign_base(
        &world.local,
        &world.root,
        FOLDER.to_owned(),
        Vec::new(),
        BaseInfo {
            replaced_epoch: 1,
            final_seq: 2,
            records: 0,
        },
    )
    .unwrap();
    let commands = peer.handle(at(25), Event::RemoteBatch(local_base2));
    complete(&mut peer, 25, commands);

    // `desk` still serves `v1` in epoch 5 and reports `(desk, 5, 2)` in its ack. Because `peer`
    // has not received `(desk, 5)`, `peer` must NOT compact epoch 7 -> 8 omitting the tombstone.
    let progress = [
        (&world.desk, 5, 2),
        (&world.local, 2, 1),
        (&world.peer, 7, 2),
    ];
    let compacted = sent(&peer.handle(
        at(30),
        Event::Acks(vec![
            ack(&world.desk, &progress),
            ack(&world.local, &progress),
            ack(&world.nas, &progress),
        ]),
    ));
    assert!(
        compacted.is_empty(),
        "must not prune tombstone while behind desk epoch 5: {compacted:?}"
    );
    assert!(peer.entry(&path("b.jpg")).unwrap().record.deleted);
}

/// A non-publisher holding stale `member_acks` must not trash a live file whose author compacted
/// it away only because another writer edited it in an unreceived epoch.
#[test]
fn non_publisher_does_not_trash_live_file_with_stale_acks() {
    let world = World::new();
    let v1 = record(&world.desk, "x.txt", Some(1), 10);
    let mut nas = device(&world, 4, 1);
    let commands = nas.handle(at(0), full_scan(Vec::new()));
    complete(&mut nas, 0, commands);
    let commands = nas.handle(at(1), batch_in(&world, &world.desk, 5, 1, vec![v1]));
    complete(&mut nas, 1, commands);

    // `nas` has stale acks from before `peer` edited `x.txt` (epoch 7) and `desk` compacted 5 -> 6.
    let stale_acks = vec![
        ack(&world.desk, &[(&world.desk, 5, 2)]),
        ack(&world.peer, &[(&world.desk, 5, 2), (&world.peer, 7, 1)]),
        ack(&world.local, &[(&world.desk, 5, 2), (&world.peer, 7, 1)]),
    ];
    nas.handle(at(10), Event::Acks(stale_acks.clone()));

    // `desk` applied `peer`'s edit and compacted epoch 5 -> 6 omitting `v1`; `nas` receives base 6
    // before receiving `peer`'s edit or `desk`'s epoch-6 ack.
    let desk_base6 = SignedBatch::sign_base(
        &world.desk,
        &world.root,
        FOLDER.to_owned(),
        Vec::new(),
        BaseInfo {
            replaced_epoch: 5,
            final_seq: 2,
            records: 0,
        },
    )
    .unwrap();
    let commands = nas.handle(at(20), Event::RemoteBatch(desk_base6));
    complete(&mut nas, 20, commands);

    // Periodic `Acks` with stale progress must NOT trash live `x.txt`.
    let commands = nas.handle(at(21), Event::Acks(stale_acks));
    assert!(
        trashed(&commands).is_empty(),
        "stale acks must not falsely trash live file: {commands:?}"
    );
    assert!(nas.entry(&path("x.txt")).is_some());
}
