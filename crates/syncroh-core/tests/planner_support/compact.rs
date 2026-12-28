// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures for the compaction and pruning tests.

use super::*;
use syncroh_core::ack::AckedProgress;
use syncroh_core::planner::MemberAck;

pub fn fp(key: &SigningKey) -> Fingerprint {
    key.public().fingerprint()
}

/// A planner signing as `seed`'s device key, compacting once a record was superseded.
pub fn device(world: &World, seed: u8, epoch: u64) -> Planner {
    let config = PlannerConfig {
        epoch,
        compact_min_records: 0,
        ..world.config()
    };
    world.build(config, Arc::new(key(seed, "device")))
}

pub fn sent(commands: &[Command]) -> Vec<SignedBatch> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::SendBatch(batch) => Some(batch.clone()),
            _ => None,
        })
        .collect()
}

pub fn ack(member: &SigningKey, progress: &[(&SigningKey, u64, u64)]) -> MemberAck {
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

pub fn absent(member: &SigningKey) -> MemberAck {
    MemberAck {
        absent: true,
        ..ack(member, &[])
    }
}

/// Every other member of `photos` (from `peer`'s view) acknowledged `peer`'s `epoch`.
pub fn peer_acks(world: &World, epoch: u64, next_seq: u64) -> Vec<MemberAck> {
    vec![
        ack(&world.local, &[(&world.peer, epoch, next_seq)]),
        ack(&world.nas, &[(&world.peer, epoch, next_seq)]),
        ack(&world.desk, &[(&world.peer, epoch, next_seq)]),
    ]
}

pub fn apply_batches(
    planner: &mut Planner,
    time: u64,
    batches: impl IntoIterator<Item = SignedBatch>,
) {
    for batch in batches {
        let commands = planner.handle(at(time), Event::RemoteBatch(batch));
        complete(planner, time, commands);
    }
}

pub fn acked_epoch(planner: &Planner, author: &SigningKey, epoch: u64) -> Option<u64> {
    let author = fp(author);
    planner
        .committed_progress()
        .into_iter()
        .find(|&(a, e, _)| a == author && e == epoch)
        .map(|(_, _, next)| next)
}

/// Answers every step and fetch as done, until the planner asks for nothing more.
pub fn complete(planner: &mut Planner, seconds: u64, commands: Vec<Command>) {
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
