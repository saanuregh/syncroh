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
