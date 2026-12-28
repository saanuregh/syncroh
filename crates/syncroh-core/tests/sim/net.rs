// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The fake network: batches broadcast and pulled per author, relayed by any node, block
//! fetches from reachable peers, and partitions, drops, duplicates and reordering.

use crate::planner_support::*;
use crate::sim::{Sim, Work};
use syncroh_core::planner::BlockRequest;

#[derive(Clone, Debug)]
pub(crate) enum Message {
    /// Batches on one stream, delivered in order. `pull` names the request they answer.
    Batches {
        batches: Vec<SignedBatch>,
        pull: Option<u64>,
    },
    Request {
        request: BatchRequest,
        pull: u64,
    },
    /// A signed acknowledgement, as `SignedAck` carries it.
    Ack {
        acker: Fingerprint,
        acker_epoch: u64,
        issued_s: u64,
        progress: Vec<syncroh_core::ack::AckedProgress>,
    },
}

pub(crate) struct Pull {
    pub(crate) node: usize,
    pub(crate) incarnation: u32,
    pub(crate) outstanding: usize,
    /// Peers whose answer arrived.
    pub(crate) answered: usize,
}

impl Sim {
    fn connected(&self, a: usize, b: usize) -> bool {
        a != b && !self.cut.contains(&(a.min(b), a.max(b)))
    }

    pub fn cut(&mut self, a: usize, b: usize) {
        if a != b {
            self.cut.insert((a.min(b), a.max(b)));
        }
    }

    pub fn isolate(&mut self, node: usize) {
        for other in 0..self.nodes.len() {
            self.cut(node, other);
        }
    }

    /// Reconnects everyone; each connection opens with both sides asking for what they lack,
    /// and parked fetches try again.
    pub fn heal(&mut self) {
        self.cut.clear();
        for node in 0..self.nodes.len() {
            self.ask_peers(node);
            for request in std::mem::take(&mut self.nodes[node].parked_fetches) {
                let incarnation = self.nodes[node].incarnation;
                self.queue.push(Work::Fetch {
                    node,
                    incarnation,
                    request,
                });
            }
        }
    }

    pub fn ask_peers(&mut self, node: usize) {
        let request = self.nodes[node].planner.batch_request();
        self.start_pull(node, request);
    }

    /// The records of a base were published before; a base only signs them again (M2
    /// decision 2), so they do not count as published here.
    pub fn send(&mut self, node: usize, batch: SignedBatch) {
        let own_epoch = self.nodes[node].planner.epoch();
        let in_base = batch.base.is_some()
            || self.nodes[node].store.iter().any(|held| {
                held.author == batch.author
                    && held.epoch == batch.epoch
                    && held
                        .base
                        .is_some_and(|base| batch.first_seq <= base.records)
            });
        if batch.author == self.nodes[node].planner_me() && !(in_base && batch.epoch == own_epoch) {
            self.check_exec_bits(node, &batch.records);
            self.published.extend(batch.records.iter().cloned());
        }
        keep(&mut self.nodes[node].store, &batch);
        for to in 0..self.nodes.len() {
            if to != node {
                let message = Message::Batches {
                    batches: vec![batch.clone()],
                    pull: None,
                };
                self.queue.push(Work::Net {
                    from: node,
                    to,
                    message,
                });
            }
        }
    }

    /// Delivers `batch` from `from` to every other node, as a forger or a relay would;
    /// unlike [`Sim::send`] it does not count as published.
    pub fn inject(&mut self, from: usize, batch: SignedBatch) {
        for to in 0..self.nodes.len() {
            if to != from {
                let message = Message::Batches {
                    batches: vec![batch.clone()],
                    pull: None,
                };
                self.queue.push(Work::Net { from, to, message });
            }
        }
    }

    pub(crate) fn start_pull(&mut self, node: usize, request: BatchRequest) {
        let id = self.next_pull;
        self.next_pull += 1;
        let peers: Vec<usize> = (0..self.nodes.len()).filter(|&to| to != node).collect();
        self.pulls.insert(
            id,
            Pull {
                node,
                incarnation: self.nodes[node].incarnation,
                outstanding: peers.len(),
                answered: 0,
            },
        );
        for to in peers {
            let message = Message::Request {
                request: request.clone(),
                pull: id,
            };
            self.queue.push(Work::Net {
                from: node,
                to,
                message,
            });
        }
        self.pull_part_done(id, 0);
    }

    /// One part of a pull finished; `added` parts started. The puller hears `PullDone` when
    /// every request and answer arrived or was lost.
    fn pull_part_done(&mut self, id: u64, added: usize) {
        let Some(pull) = self.pulls.get_mut(&id) else {
            return;
        };
        pull.outstanding += added;
        if pull.outstanding == 0 {
            let pull = self.pulls.remove(&id).unwrap();
            self.queue.push(Work::Event {
                node: pull.node,
                incarnation: pull.incarnation,
                event: Event::PullDone {
                    answered: pull.answered,
                },
            });
        }
    }

    fn finish_part(&mut self, id: Option<u64>, added: usize) {
        if let Some(id) = id {
            if let Some(pull) = self.pulls.get_mut(&id) {
                pull.outstanding -= 1;
            }
            self.pull_part_done(id, added);
        }
    }

    pub(crate) fn deliver(&mut self, from: usize, to: usize, message: Message) {
        let pull = match &message {
            Message::Batches { pull, .. } => *pull,
            Message::Request { pull, .. } => Some(*pull),
            Message::Ack { .. } => None,
        };
        if !self.connected(from, to) || self.rng.chance(self.faults.drop) {
            self.finish_part(pull, 0);
            return;
        }
        if pull.is_none() && self.rng.chance(self.faults.duplicate) {
            self.queue.push(Work::Net {
                from,
                to,
                message: message.clone(),
            });
        }
        match message {
            Message::Ack { .. } => self.receive_ack(from, to, message),
            Message::Request { request, pull } => {
                let batches = answer(&self.nodes[to].store, &request);
                let reply = Message::Batches {
                    batches,
                    pull: Some(pull),
                };
                self.queue.push(Work::Net {
                    from: to,
                    to: from,
                    message: reply,
                });
                self.finish_part(Some(pull), 1);
            }
            Message::Batches { batches, pull } => {
                if let Some(pull) = pull.and_then(|id| self.pulls.get_mut(&id)) {
                    pull.answered += 1;
                }
                // A node serves only what it accepted, as it serves from its index.
                for batch in batches {
                    if !self.handle(to, Event::RemoteBatch(batch.clone())) {
                        keep(&mut self.nodes[to].store, &batch);
                    }
                }
                self.finish_part(pull, 0);
            }
        }
    }

    /// Serves content from a reachable peer, as a node serves it: from a path its index lists
    /// with that content, where the file still holds it.
    pub(crate) fn fetch(&mut self, node: usize, request: BlockRequest) {
        let content = request.content;
        let source = (0..self.nodes.len())
            .find(|&peer| self.connected(node, peer) && self.nodes[peer].serves(&content));
        if source.is_some() {
            self.nodes[node].fs.tmp.insert(request.content);
            self.queue_event(
                node,
                Event::BlocksReady {
                    content: request.content,
                },
            );
        } else if !self.nodes.iter().any(|peer| peer.serves(&content))
            && self.rng.chance(self.faults.fetch_fail)
        {
            // Every member would answer that the content is gone.
            self.queue_event(node, Event::ApplyFailed { path: request.path });
        } else {
            self.nodes[node].parked_fetches.push(request);
        }
    }
}

impl Sim {
    /// The driver stops a fetch the planner no longer wants, drops what it fetched, and never
    /// delivers the `BlocksReady` of that fetch.
    pub(crate) fn cancel_fetch(&mut self, node: usize, content: [u8; 32]) {
        let entry = &mut self.nodes[node];
        entry
            .parked_fetches
            .retain(|request| request.content != content);
        entry.fs.tmp.remove(&content);
        self.queue.retain(|work| match work {
            Work::Fetch {
                node: to, request, ..
            } => *to != node || request.content != content,
            Work::Event {
                node: to,
                event: Event::BlocksReady { content: ready },
                ..
            } => *to != node || *ready != content,
            _ => true,
        });
    }
}

fn same_batch(a: &SignedBatch, b: &SignedBatch) -> bool {
    a.author == b.author
        && a.epoch == b.epoch
        && a.first_seq == b.first_seq
        && a.signature == b.signature
}

/// A base archives its author's replaced epochs, which are never served again.
fn keep(store: &mut Vec<SignedBatch>, batch: &SignedBatch) {
    if let Some(base) = batch.base {
        store.retain(|held| held.author != batch.author || held.epoch > base.replaced_epoch);
    }
    if !store.iter().any(|held| same_batch(held, batch)) {
        store.push(batch.clone());
    }
}

/// The batches a peer lacks, per author and epoch from its progress on, in author order and
/// sequence order within an epoch, as task 11 serves them.
fn answer(store: &[SignedBatch], request: &BatchRequest) -> Vec<SignedBatch> {
    let mut batches: Vec<SignedBatch> = store
        .iter()
        .filter(|batch| batch.folder == request.folder)
        .filter(|batch| {
            let seen = request
                .seen
                .get(&batch.author)
                .and_then(|epochs| epochs.iter().find(|seen| seen.epoch == batch.epoch));
            let end = batch.first_seq + batch.records.len() as u64;
            seen.is_none_or(|seen| end > seen.next_seq)
        })
        .cloned()
        .collect();
    batches.sort_by_key(|b| (b.author, b.epoch, b.first_seq));
    batches
}
