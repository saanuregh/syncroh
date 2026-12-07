// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compaction, bases and tombstone pruning (M2 decisions 2, 4 and 5).

mod planner_support;

use planner_support::*;
use syncroh_core::ack::AckedProgress;
use syncroh_core::index::BaseInfo;
use syncroh_core::planner::MemberAck;

fn fp(key: &SigningKey) -> Fingerprint {
    key.public().fingerprint()
}

/// A planner signing as `seed`'s device key, compacting once a record was superseded.
fn device(world: &World, seed: u8, epoch: u64) -> Planner {
    let config = PlannerConfig {
        epoch,
        compact_min_records: 0,
        ..world.config()
    };
    world.build(config, Arc::new(key(seed, "device")))
}

fn sent(commands: &[Command]) -> Vec<SignedBatch> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::SendBatch(batch) => Some(batch.clone()),
            _ => None,
        })
        .collect()
}

fn ack(member: &SigningKey, progress: &[(&SigningKey, u64, u64)]) -> MemberAck {
    MemberAck {
        member: fp(member),
        absent: false,
        progress: progress
            .iter()
            .map(|&(author, epoch, next_seq)| AckedProgress {
                author: fp(author),
                epoch,
                next_seq,
            })
            .collect(),
    }
}

fn absent(member: &SigningKey) -> MemberAck {
    MemberAck {
        absent: true,
        ..ack(member, &[])
    }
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

/// `peer` writes `a.jpg` and `b.jpg` in epoch 7, edits `a.jpg` and deletes `b.jpg`; returns
/// the planner and every batch it sent, in order.
fn peer_history(world: &World) -> (Planner, Vec<SignedBatch>) {
    let mut peer = device(world, 3, 7);
    let mut batches = Vec::new();
    batches.extend(sent(&peer.handle(
        at(0),
        full_scan(vec![file("a.jpg", 1, 10), file("b.jpg", 2, 10)]),
    )));
    batches.extend(sent(
        &peer.handle(at(10), full_scan(vec![file("a.jpg", 3, 20)])),
    ));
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

/// `local` holds `peer`'s history up to the base, and the base.
fn local_with_base(world: &World) -> (Planner, Vec<SignedBatch>, SignedBatch) {
    let (mut peer, history) = peer_history(world);
    let base = compact(world, &mut peer).remove(0);
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    for batch in history.iter().chain([&base]) {
        let commands = local.handle(at(1), Event::RemoteBatch(batch.clone()));
        complete(&mut local, 1, commands);
    }
    (local, history, base)
}

/// Every other member acknowledged `peer`'s base epoch 8 up to `next_seq`.
fn base_acks(world: &World, next_seq: u64) -> Vec<MemberAck> {
    vec![
        ack(&world.peer, &[(&world.peer, 8, next_seq)]),
        ack(&world.nas, &[(&world.peer, 8, next_seq)]),
        ack(&world.desk, &[(&world.peer, 8, next_seq)]),
    ]
}

#[test]
fn a_tombstone_whose_history_was_compacted_is_pruned_once_everyone_acknowledged_it() {
    let world = World::new();
    let (mut local, _, _) = local_with_base(&world);
    let b = path("b.jpg");

    let mut behind = base_acks(&world, 3);
    behind[1] = ack(&world.nas, &[(&world.peer, 8, 2)]);
    local.handle(at(10), Event::Acks(behind));
    assert!(local.entry(&b).is_some(), "nas has not acknowledged it");

    let mut unaware = base_acks(&world, 3);
    unaware[2] = ack(&world.desk, &[(&world.peer, 7, 5)]);
    local.handle(at(11), Event::Acks(unaware));
    assert!(local.entry(&b).is_some(), "desk may still serve epoch 7");

    let mut nas_absent = base_acks(&world, 3);
    nas_absent[1] = absent(&world.nas);
    local.handle(at(12), Event::Acks(nas_absent));
    assert!(local.entry(&b).is_none(), "an absent member does not count");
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

/// `desk` wrote `b.jpg` and `peer` deleted it. `desk`'s epoch 5 still serves the live version,
/// so the tombstone stays; so it does after `desk`'s base when `desk`, as a send-only device
/// that never applied the delete, keeps its own version. Once a base of `desk` leaves the
/// version out, the tombstone goes.
/// `local` holds `desk`'s `b.jpg` from desk's epoch 5 and `peer`'s delete of it.
fn local_with_desk_delete(world: &World) -> (Planner, FileRecord) {
    let mut local = world.planner();
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    let written = record(&world.desk, "b.jpg", Some(9), 5);
    let deleted = edit(&world.peer, &written, None, 20, 20);
    let commands = local.handle(
        at(1),
        batch_in(world, &world.desk, 5, 1, vec![written.clone()]),
    );
    complete(&mut local, 1, commands);
    let commands = local.handle(at(2), batch_in(world, &world.peer, 7, 1, vec![deleted]));
    complete(&mut local, 2, commands);
    assert!(local.entry(&path("b.jpg")).unwrap().record.deleted);
    (local, written)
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

/// Every other member acknowledged desk's epoch and peer's epoch 7.
fn desk_acks(world: &World, desk_epoch: u64, desk_next: u64) -> Event {
    let progress = [(&world.desk, desk_epoch, desk_next), (&world.peer, 7, 2)];
    Event::Acks(vec![
        ack(&world.peer, &progress),
        ack(&world.nas, &progress),
        ack(&world.desk, &progress),
    ])
}

/// `desk` wrote `b.jpg` and `peer` deleted it. `desk`'s epoch 5 still serves the live version,
/// so the tombstone stays; so it does after `desk`'s base when `desk`, as a send-only device
/// that never applied the delete, keeps its own version. Once a base of `desk` leaves the
/// version out, the tombstone goes.
#[test]
fn a_tombstone_stays_while_a_send_only_members_version_is_served() {
    let world = World::new();
    let b = path("b.jpg");
    let (mut local, written) = local_with_desk_delete(&world);
    local.handle(at(10), desk_acks(&world, 5, 2));
    assert!(
        local.entry(&b).is_some(),
        "desk's epoch 5 serves the live version"
    );
    let commands = local.handle(at(11), desk_base(&world, vec![written]));
    complete(&mut local, 11, commands);
    local.handle(at(12), desk_acks(&world, 6, 2));
    assert!(local.entry(&b).is_some(), "desk's base still serves it");

    let (mut local, _) = local_with_desk_delete(&world);
    let commands = local.handle(at(11), desk_base(&world, Vec::new()));
    complete(&mut local, 11, commands);
    local.handle(at(12), desk_acks(&world, 6, 1));
    assert!(local.entry(&b).is_none());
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

    // Away from local, peer deletes c.jpg, compacts, and prunes the tombstone; its next base
    // leaves c.jpg out.
    sent(&peer.handle(at(10), full_scan(Vec::new())));
    let acks = |next| {
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, 7, next)]),
            absent(&world.nas),
            absent(&world.desk),
        ])
    };
    let first_base = sent(&peer.handle(at(20), acks(3)));
    assert_eq!(first_base[0].base.unwrap().records, 1);
    let pruned = Event::Acks(vec![
        ack(&world.local, &[(&world.peer, 8, 2)]),
        absent(&world.nas),
        absent(&world.desk),
    ]);
    peer.handle(at(30), pruned);
    assert!(peer.entry(&path("c.jpg")).is_none());

    // local, not counted meanwhile, learns the second base after the first one.
    let mut second_peer = peer;
    let more = sent(&second_peer.handle(
        at(40),
        full_scan(vec![file("d.jpg", 6, 40), file("e.jpg", 7, 40)]),
    ));
    sent(&second_peer.handle(
        at(50),
        full_scan(vec![file("d.jpg", 8, 50), file("e.jpg", 7, 40)]),
    ));
    let second_base = sent(&second_peer.handle(
        at(60),
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, 8, 5)]),
            absent(&world.nas),
            absent(&world.desk),
        ]),
    ));
    assert!(!more.is_empty());
    let base = second_base[0].clone();
    assert_eq!(base.base.unwrap().replaced_epoch, 8);
    assert!(base.records.iter().all(|r| r.path.as_str() != "c.jpg"));
    let commands = local.handle(at(61), Event::RemoteBatch(base));
    complete(&mut local, 61, commands);
    let commands = local.handle(
        at(62),
        Event::Acks(vec![
            ack(&world.peer, &[(&world.peer, 9, 3)]),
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
            ack(&world.peer, &[(&world.peer, 9, 3)]),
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

    sent(&peer.handle(at(10), full_scan(vec![file("d.jpg", 6, 10)])));
    let only_local = |next| {
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, 7, next)]),
            absent(&world.nas),
            absent(&world.desk),
        ])
    };
    sent(&peer.handle(at(20), only_local(4)));
    peer.handle(
        at(30),
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, 8, 3)]),
            absent(&world.nas),
            absent(&world.desk),
        ]),
    );
    assert!(peer.entry(&path("c.jpg")).is_none());
    sent(&peer.handle(at(40), full_scan(vec![file("d.jpg", 7, 40)])));
    let base = sent(&peer.handle(
        at(50),
        Event::Acks(vec![
            ack(&world.local, &[(&world.peer, 8, 4)]),
            absent(&world.nas),
            absent(&world.desk),
        ]),
    ))
    .remove(0);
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
