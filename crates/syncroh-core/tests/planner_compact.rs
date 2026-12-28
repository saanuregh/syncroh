// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compaction, bases and tombstone pruning (M2 decisions 2, 4 and 5).

mod planner_support;

use planner_support::compact::*;
use planner_support::*;
use syncroh_core::index::BaseInfo;

/// `peer` writes `a.jpg` and `b.jpg` in epoch 7, edits `a.jpg` and deletes `b.jpg`; returns
/// the planner and every batch it sent, in order.
fn peer_history(world: &World) -> (Planner, Vec<SignedBatch>) {
    let mut peer = device(world, 3, 7);
    let mut batches = Vec::new();
    batches.extend(sent(&peer.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    )));
    batches.extend(sent(&handle_and_judge(
        &mut peer,
        at(10),
        full_scan(vec![file("a.jpg", 3, 20)]),
    )));
    (peer, batches)
}

/// Every other member of `photos` acknowledged all of `peer`'s epoch 7.
fn all_acked(world: &World, through: u64) -> Vec<Event> {
    vec![Event::Acks(vec![
        ack(&world.local, &[(&world.peer, 7, through)]),
        ack(&world.nas, &[(&world.peer, 7, through)]),
        ack(&world.desk, &[(&world.peer, 7, through)]),
    ])]
}

fn compact(world: &World, peer: &mut Planner) -> Vec<SignedBatch> {
    let mut batches = Vec::new();
    for event in all_acked(world, 5) {
        batches.extend(sent(&peer.handle(at(100), event)));
    }
    batches
}

#[test]
fn compacts_once_every_counted_member_acknowledged_the_epoch() {
    let world = World::new();
    let (mut peer, history) = peer_history(&world);
    assert_eq!(history.iter().map(|b| b.records.len()).sum::<usize>(), 4);

    let partial = Event::Acks(vec![
        ack(&world.local, &[(&world.peer, 7, 5)]),
        ack(&world.nas, &[(&world.peer, 7, 4)]),
        ack(&world.desk, &[(&world.peer, 7, 5)]),
    ]);
    assert!(sent(&peer.handle(at(50), partial)).is_empty());
    assert_eq!(peer.compaction_waits(), vec![fp(&world.nas)]);

    let base = compact(&world, &mut peer);
    assert_eq!(base.len(), 1);
    let base = &base[0];
    assert_eq!(
        base.base,
        Some(BaseInfo {
            replaced_epoch: 7,
            final_seq: 5,
            records: 2,
        })
    );
    assert_eq!((base.epoch, base.first_seq), (8, 1));
    let kept: Vec<(String, bool)> = base
        .records
        .iter()
        .map(|record| (record.path.to_string(), record.deleted))
        .collect();
    assert_eq!(
        kept,
        vec![("a.jpg".to_owned(), false), ("b.jpg".to_owned(), true)]
    );
    base.verify(&world.root).unwrap();
    assert_eq!(peer.epoch(), 8);

    // Its own replaced epoch relayed back is refused, not taken for a clone.
    let stale = Event::RemoteBatch(history[0].clone());
    let commands = peer.handle(at(101), stale);
    assert!(reports(&commands).iter().any(|event| matches!(
        event,
        StatusEvent::BatchRejected {
            reason: RejectReason::Replaced { replaced_epoch: 7 },
            ..
        }
    )));
    assert!(peer.compaction_waits().len() == 3);
}

#[test]
fn an_absent_member_does_not_hold_compaction_back() {
    let world = World::new();
    let (mut peer, _) = peer_history(&world);
    let acks = Event::Acks(vec![
        ack(&world.local, &[(&world.peer, 7, 5)]),
        absent(&world.nas),
        ack(&world.desk, &[(&world.peer, 7, 5)]),
    ]);
    let base = sent(&peer.handle(at(100), acks));
    assert_eq!(base.len(), 1);
    assert_eq!(peer.absent_members(), vec![fp(&world.nas)]);
}

#[test]
fn a_base_is_never_encoded_as_a_plain_batch() {
    let world = World::new();
    let (mut peer, history) = peer_history(&world);
    let base = compact(&world, &mut peer).remove(0);
    assert!(postcard::to_allocvec(&base).is_err());
    let chunk = syncroh_core::index::BaseChunk::of(&base).unwrap();
    let bytes = postcard::to_allocvec(&chunk).unwrap();
    let back: syncroh_core::index::BaseChunk = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(back.into_batch(), base);
    // A plain batch keeps its bytes: the base field adds none.
    let plain = postcard::to_allocvec(&history[0]).unwrap();
    let decoded: SignedBatch = postcard::from_bytes(&plain).unwrap();
    assert_eq!(decoded, history[0]);
    decoded.verify(&world.root).unwrap();
}

#[test]
fn a_new_device_takes_the_base_as_the_authors_state() {
    let world = World::new();
    let (mut peer, _) = peer_history(&world);
    let base = compact(&world, &mut peer).remove(0);
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    let commands = local.handle(at(1), Event::RemoteBatch(base.clone()));
    assert_eq!(fetched(&commands), vec![("a.jpg".to_owned(), hash(3))]);
    complete(&mut local, 1, commands);
    assert!(local.entry(&path("b.jpg")).unwrap().record.deleted);
    let seen = local.batch_request().seen;
    let epochs: Vec<u64> = seen[&fp(&world.peer)].iter().map(|p| p.epoch).collect();
    assert_eq!(epochs, vec![8]);
}

#[test]
fn a_lagging_device_takes_the_base_and_refuses_the_replaced_epoch() {
    let world = World::new();
    let (mut peer, history) = peer_history(&world);
    let base = compact(&world, &mut peer).remove(0);
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    // It got the first batch of epoch 7 only.
    let commands = local.handle(at(1), Event::RemoteBatch(history[0].clone()));
    complete(&mut local, 1, commands);
    let commands = local.handle(at(2), Event::RemoteBatch(base));
    complete(&mut local, 2, commands);
    assert_eq!(
        local.entry(&path("a.jpg")).unwrap().record.content,
        Some(hash(3))
    );
    assert!(local.entry(&path("b.jpg")).unwrap().record.deleted);
    let seen = &local.batch_request().seen[&fp(&world.peer)];
    assert!(seen.iter().all(|progress| progress.epoch == 8));

    let commands = local.handle(at(3), Event::RemoteBatch(history[1].clone()));
    assert!(reports(&commands).iter().any(|event| matches!(
        event,
        StatusEvent::BatchRejected {
            reason: RejectReason::Replaced { replaced_epoch: 7 },
            ..
        }
    )));
    assert!(!commands.iter().any(touches_disk));
}

/// `peer` with base epoch 8 (`a.jpg` live, `b.jpg` deleted) and `local` holding history + base.
fn peer_and_local_with_base(world: &World) -> (Planner, Planner) {
    let (mut peer, history) = peer_history(world);
    let base = compact(world, &mut peer).remove(0);
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    apply_batches(&mut local, 1, history.into_iter().chain([base]));
    (peer, local)
}

#[test]
fn a_tombstone_whose_history_was_compacted_is_pruned_once_everyone_acknowledged_it() {
    let world = World::new();
    let (mut peer, mut local) = peer_and_local_with_base(&world);
    let b = path("b.jpg");

    let mut behind = peer_acks(&world, 8, 3);
    behind[1] = ack(&world.nas, &[(&world.peer, 8, 2)]);
    assert!(sent(&peer.handle(at(10), Event::Acks(behind))).is_empty());
    assert!(peer.entry(&b).is_some(), "nas has not acknowledged it");

    let mut unaware = peer_acks(&world, 8, 3);
    unaware[2] = ack(&world.desk, &[(&world.peer, 7, 5)]);
    assert!(sent(&peer.handle(at(11), Event::Acks(unaware))).is_empty());
    assert!(peer.entry(&b).is_some(), "desk may still serve epoch 7");

    // Phase 1: once every counted member acknowledged epoch 8, `peer` compacts epoch 8 -> 9
    // omitting `b.jpg`, while keeping `b.jpg` locally until everyone learns epoch 9.
    let mut nas_absent = peer_acks(&world, 8, 3);
    nas_absent[1] = absent(&world.nas);
    let pruned_base = sent(&peer.handle(at(12), Event::Acks(nas_absent)));
    assert_eq!(pruned_base.len(), 1);
    let pruned_base = pruned_base.into_iter().next().unwrap();
    assert_eq!(
        pruned_base.base,
        Some(BaseInfo {
            replaced_epoch: 8,
            final_seq: 3,
            records: 1,
        })
    );
    assert!(pruned_base.records.iter().all(|r| r.path != b));
    assert!(
        peer.entry(&b).is_some(),
        "author keeps tombstone until epoch 9 is learned"
    );

    // Phase 2: `local` receives epoch 9, waits until `desk` also learns epoch 9, then both
    // `peer` and `local` drop `b.jpg`.
    let commands = local.handle(at(13), Event::RemoteBatch(pruned_base));
    complete(&mut local, 13, commands);
    local.handle(
        at(14),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 2)]),
            absent(&world.nas),
            ack(&world.desk, &[(&world.peer, 8, 3)]),
        ]),
    );
    assert!(
        local.entry(&b).is_some(),
        "writer waits until every counted member learned epoch 9"
    );

    let mut learned_on_peer = peer_acks(&world, 9, 2);
    learned_on_peer[1] = absent(&world.nas);
    peer.handle(at(15), Event::Acks(learned_on_peer));
    local.handle(
        at(15),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 2)]),
            absent(&world.nas),
            ack(&world.desk, &[(&world.peer, 9, 2)]),
        ]),
    );
    assert!(peer.entry(&b).is_none(), "an absent member does not count");
    assert!(local.entry(&b).is_none(), "an absent member does not count");
    assert!(peer.entry(&path("a.jpg")).is_some());
    assert!(local.entry(&path("a.jpg")).is_some());
}

#[test]
fn a_tombstone_stays_while_a_served_batch_holds_a_version_it_replaced() {
    let world = World::new();
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    let live = record(&world.peer, "b.jpg", Some(2), 10);
    let gone = edit(&world.peer, &live, None, 20, 20);
    for (seq, record) in [(1, live), (2, gone)] {
        let commands = local.handle(at(1), batch(&world, &world.peer, seq, vec![record]));
        complete(&mut local, 1, commands);
    }
    let acks = vec![
        ack(&world.peer, &[(&world.peer, 7, 3)]),
        ack(&world.nas, &[(&world.peer, 7, 3)]),
        ack(&world.desk, &[(&world.peer, 7, 3)]),
    ];
    local.handle(at(10), Event::Acks(acks));
    assert!(
        local.entry(&path("b.jpg")).unwrap().record.deleted,
        "epoch 7 still serves the live version"
    );
}

/// `desk` wrote `b.jpg` in epoch 5 and `peer` deleted it in epoch 7. `desk`'s epoch 5 still
/// serves the live version, so `peer` does not prune the tombstone; so it stays after `desk`'s
/// base when `desk`, as a send-only device that never applied the delete, keeps its own
/// version. Once a base of `desk` leaves the version out, `peer` compacts the tombstone out
/// into epoch 8 and drops it once everyone learns epoch 8.
fn peer_with_desk_delete(world: &World) -> (Planner, FileRecord) {
    let mut peer = device(world, 3, 7);
    let commands = peer.handle(at(0), full_scan(Vec::new()));
    complete(&mut peer, 0, commands);
    let written = record(&world.desk, "b.jpg", Some(9), 5);
    let commands = peer.handle(
        at(1),
        batch_in(world, &world.desk, 5, 1, vec![written.clone()]),
    );
    complete(&mut peer, 1, commands);
    let commands = handle_and_judge(&mut peer, at(20), full_scan(Vec::new()));
    assert_eq!(sent(&commands).len(), 1);
    assert!(peer.entry(&path("b.jpg")).unwrap().record.deleted);
    (peer, written)
}

fn desk_base(world: &World, records: Vec<FileRecord>) -> Event {
    let count = records.len() as u64;
    let records = records
        .into_iter()
        .zip(1..)
        .map(|(record, sequence)| FileRecord { sequence, ..record })
        .collect();
    let info = BaseInfo {
        replaced_epoch: 5,
        final_seq: 2,
        records: count,
    };
    let signed =
        SignedBatch::sign_base(&world.desk, &world.root, FOLDER.to_owned(), records, info).unwrap();
    Event::RemoteBatch(signed)
}

/// Every other member (from `peer`'s view) acknowledged desk's epoch and peer's epoch.
fn desk_acks(
    world: &World,
    desk_epoch: u64,
    desk_next: u64,
    peer_epoch: u64,
    peer_next: u64,
) -> Event {
    let progress = [
        (&world.desk, desk_epoch, desk_next),
        (&world.peer, peer_epoch, peer_next),
    ];
    Event::Acks(vec![
        ack(&world.local, &progress),
        ack(&world.nas, &progress),
        ack(&world.desk, &progress),
    ])
}

#[test]
fn a_tombstone_stays_while_a_send_only_members_version_is_served() {
    let world = World::new();
    let b = path("b.jpg");
    let (mut peer, written) = peer_with_desk_delete(&world);
    assert!(sent(&peer.handle(at(30), desk_acks(&world, 5, 2, 7, 2))).is_empty());
    assert!(
        peer.entry(&b).is_some(),
        "desk's epoch 5 serves the live version"
    );
    let commands = peer.handle(at(31), desk_base(&world, vec![written]));
    complete(&mut peer, 31, commands);
    assert!(sent(&peer.handle(at(32), desk_acks(&world, 6, 2, 7, 2))).is_empty());
    assert!(peer.entry(&b).is_some(), "desk's base still serves it");

    let (mut peer, _) = peer_with_desk_delete(&world);
    let commands = peer.handle(at(31), desk_base(&world, Vec::new()));
    complete(&mut peer, 31, commands);
    let pruned = sent(&peer.handle(at(32), desk_acks(&world, 6, 1, 7, 2)));
    assert_eq!(pruned.len(), 1);
    assert_eq!(pruned[0].base.unwrap().records, 0);
    assert!(peer.entry(&b).is_some(), "waits for epoch 8 to be learned");
    peer.handle(at(33), desk_acks(&world, 6, 1, 8, 1));
    assert!(peer.entry(&b).is_none());
}

#[test]
fn a_record_its_authors_base_left_out_is_an_orphan_and_goes_to_the_trash() {
    let world = World::new();
    let mut peer = device(&world, 3, 7);
    let first = sent(&peer.handle(at(0), full_scan(vec![file("c.jpg", 5, 10)])));
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    let commands = local.handle(at(1), Event::RemoteBatch(first[0].clone()));
    complete(&mut local, 1, commands);
    assert!(local.entry(&path("c.jpg")).is_some());

    // Away from local, peer deletes c.jpg, compacts epoch 7 -> 8 (keeping the tombstone), then
    // compacts epoch 8 -> 9 leaving c.jpg out and drops the tombstone once epoch 9 is learned.
    sent(&handle_and_judge(&mut peer, at(10), full_scan(Vec::new())));
    let only_local = |epoch, next| {
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, epoch, next)]),
            absent(&world.nas),
            absent(&world.desk),
        ])
    };
    let first_base = sent(&peer.handle(at(20), only_local(7, 3)));
    assert_eq!(first_base[0].base.unwrap().records, 1);
    let second_base = sent(&peer.handle(at(30), only_local(8, 2)));
    assert_eq!(second_base.len(), 1);
    let base = second_base[0].clone();
    assert_eq!(base.base.unwrap().replaced_epoch, 8);
    assert_eq!(base.base.unwrap().records, 0);
    assert!(base.records.iter().all(|r| r.path.as_str() != "c.jpg"));
    peer.handle(at(35), only_local(9, 1));
    assert!(peer.entry(&path("c.jpg")).is_none());

    // local, which only ever saw epoch 7's live c.jpg, learns epoch 9 (replacing 8 and 7).
    let commands = local.handle(at(61), Event::RemoteBatch(base));
    complete(&mut local, 61, commands);
    let commands = local.handle(
        at(62),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 1)]),
            absent(&world.nas),
            absent(&world.desk),
        ]),
    );
    assert_eq!(trashed(&commands), vec!["c.jpg".to_owned()]);
    assert!(sent(&commands).is_empty(), "an orphan is never published");
    complete(&mut local, 62, commands);
    local.handle(
        at(63),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 1)]),
            absent(&world.nas),
            absent(&world.desk),
        ]),
    );
    assert!(local.entry(&path("c.jpg")).is_none());
}

#[test]
fn an_edit_over_an_orphan_survives_as_a_newer_version() {
    let world = World::new();
    let mut peer = device(&world, 3, 7);
    let first = sent(&peer.handle(at(0), full_scan(vec![file("c.jpg", 5, 10)])));
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    let commands = local.handle(at(1), Event::RemoteBatch(first[0].clone()));
    complete(&mut local, 1, commands);
    let old = local.entry(&path("c.jpg")).unwrap().record.clone();

    sent(&handle_and_judge(
        &mut peer,
        at(10),
        full_scan(vec![file("d.jpg", 6, 10)]),
    ));
    let only_local = |epoch, next| {
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, epoch, next)]),
            absent(&world.nas),
            absent(&world.desk),
        ])
    };
    sent(&peer.handle(at(20), only_local(7, 4)));
    let base = sent(&peer.handle(at(30), only_local(8, 3))).remove(0);
    peer.handle(at(35), only_local(9, 2));
    assert!(peer.entry(&path("c.jpg")).is_none());
    let commands = local.handle(at(51), Event::RemoteBatch(base));
    complete(&mut local, 51, commands);
    let commands = local.handle(
        at(52),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 2)]),
            absent(&world.nas),
            absent(&world.desk),
        ]),
    );
    assert_eq!(trashed(&commands), vec!["c.jpg".to_owned()]);
    // The user had edited c.jpg: the trash step finds another file and fails.
    local.handle(
        at(53),
        Event::ApplyFailed {
            path: path("c.jpg"),
        },
    );
    let commands = local.handle(at(54), scan_of(&["c.jpg"], vec![file("c.jpg", 9, 54)]));
    let published = sent(&commands);
    let edit = &published[0].records[0];
    assert_eq!(edit.content, Some(hash(9)));
    assert!(old.version.seen_by(&edit.version) && old.version != edit.version);
}

/// `local` refuses `peer`'s base under a spec that bars `peer` from `b.jpg`: it keeps
/// `peer`'s replaced epoch, so nothing of `peer`'s becomes an orphan and nothing is trashed.
#[test]
fn a_refused_base_replaces_nothing() {
    let world = World::new();
    let (mut peer, history) = peer_history(&world);
    let base = compact(&world, &mut peer).remove(0);
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    for batch in &history {
        let commands = local.handle(at(1), Event::RemoteBatch(batch.clone()));
        complete(&mut local, 1, commands);
    }
    let peer_fp = fp(&world.peer);
    let barred = PolicyFile {
        name: "bar-b.cedar".to_owned(),
        source: format!(
            r#"forbid (principal == Device::"{peer_fp}", action in [Action::"Write", Action::"Delete"], resource)
            when {{ context.path like "b*" }};"#
        ),
    };
    local.handle(at(2), Event::SpecChanged(world.spec(vec![barred])));
    let commands = local.handle(at(3), Event::RemoteBatch(base));
    assert!(reports(&commands).iter().any(|event| matches!(
        event,
        StatusEvent::BatchRejected {
            reason: RejectReason::Unauthorized { .. },
            ..
        }
    )));
    let acks = vec![
        ack(&world.peer, &[(&world.peer, 8, 3), (&world.peer, 7, 5)]),
        ack(&world.nas, &[(&world.peer, 8, 3), (&world.peer, 7, 5)]),
        ack(&world.desk, &[(&world.peer, 8, 3), (&world.peer, 7, 5)]),
    ];
    let commands = local.handle(at(4), Event::Acks(acks));
    assert!(!commands.iter().any(touches_disk));
    assert!(local.entry(&path("a.jpg")).is_some());
    let seen = &local.batch_request().seen[&peer_fp];
    assert!(seen.iter().any(|progress| progress.epoch == 7));
}
