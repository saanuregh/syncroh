// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Acknowledgements, absence and compaction (M2 decisions 2 to 6): each node keeps the
//! highest acknowledged sequence per acker, author and epoch as the node's store does, hears
//! acks over the faulty network and passes on the ones that raised something, and hands them
//! to its planner, which compacts and prunes. Also tracks which published tombstones every
//! counted node committed, for `check::deleted_stays_deleted`.

use crate::net::Message;
use crate::planner_support::*;
use crate::sim::{Sim, Work};
use syncroh_core::ack::AckedProgress;
use syncroh_core::planner::MemberAck;

const DAY_S: u64 = 24 * 60 * 60;

/// What a node holds of one acker's acknowledgements.
#[derive(Clone, Debug, Default)]
pub struct Heard {
    pub acker_epoch: u64,
    pub heard_s: u64,
    pub progress: BTreeMap<(Fingerprint, u64), u64>,
}

/// A tombstone some node published, and the nodes whose index holds it or a newer record. A
/// node that loses its index leaves `committed` and joins again once its index covers the
/// tombstone again, also after settling, so an empty `committed` means every holder lost it.
#[derive(Clone, Debug)]
pub struct Tombstone {
    pub record: FileRecord,
    pub committed: BTreeSet<usize>,
    /// Every node that counted at the time had committed it.
    pub settled: bool,
    /// Nodes absent past the limit that had not committed it when it settled: a delete they
    /// missed may come back on them (the known limit of decision 4).
    pub missed: BTreeSet<usize>,
}

#[derive(Default)]
pub struct History {
    /// Per node, per acker.
    pub acks: Vec<BTreeMap<Fingerprint, Heard>>,
    /// Nodes peers stopped counting since an `Absent` op, until one of their acks arrives.
    pub absent_now: BTreeSet<usize>,
    pub tombstones: Vec<Tombstone>,
    /// How many of `Sim::published` were looked at for tombstones.
    pub published_seen: usize,
    /// Per node, the newest version of each path it dropped from its index (pruned or an
    /// orphan); a later record there that this one dominates is a resurrection.
    pub forgotten: Vec<BTreeMap<NfcPath, VersionVector>>,
}

impl Sim {
    fn history_for(&mut self, node: usize) {
        let nodes = self.nodes.len();
        if self.history.acks.len() < nodes {
            self.history.acks.resize_with(nodes, BTreeMap::new);
            self.history.forgotten.resize_with(nodes, BTreeMap::new);
        }
        debug_assert!(node < nodes);
    }

    /// The node signs what it committed and sends it to every other node. A real node
    /// acknowledges only saved state, so the save the sim restores after a crash moves up.
    pub fn send_ack(&mut self, node: usize) {
        self.history_for(node);
        let planner = &self.nodes[node].planner;
        let progress = planner
            .committed_progress()
            .into_iter()
            .map(|(author, epoch, next_seq)| AckedProgress {
                author,
                epoch,
                next_seq,
            })
            .collect();
        let message = Message::Ack {
            acker: self.nodes[node].planner_me(),
            acker_epoch: planner.epoch(),
            issued_s: self.now.as_secs(),
            progress,
        };
        self.nodes[node].saved = Some(self.nodes[node].planner.state());
        self.broadcast_ack(node, None, message);
    }

    fn broadcast_ack(&mut self, from: usize, except: Option<usize>, message: Message) {
        for to in 0..self.nodes.len() {
            if to != from && Some(to) != except {
                let message = message.clone();
                self.queue.push(Work::Net { from, to, message });
            }
        }
    }

    /// Stores what the ack raises and passes it on when something rose, as a node does.
    pub(crate) fn receive_ack(&mut self, from: usize, to: usize, message: Message) {
        let Message::Ack {
            acker,
            acker_epoch,
            issued_s,
            ref progress,
        } = message
        else {
            return;
        };
        self.history_for(to);
        if acker == self.nodes[to].planner_me() {
            return;
        }
        if let Some(index) = self.nodes.iter().position(|n| n.planner_me() == acker) {
            self.history.absent_now.remove(&index);
        }
        let book = self.history.acks[to].entry(acker).or_default();
        if acker_epoch < book.acker_epoch {
            return;
        }
        let mut raised = false;
        if acker_epoch > book.acker_epoch {
            *book = Heard {
                acker_epoch,
                ..Heard::default()
            };
            raised = true;
        }
        for acked in progress {
            let next = book
                .progress
                .entry((acked.author, acked.epoch))
                .or_insert(0);
            if acked.next_seq > *next {
                *next = acked.next_seq;
                raised = true;
            }
        }
        if issued_s > book.heard_s {
            book.heard_s = issued_s;
            raised = true;
        }
        if raised {
            self.broadcast_ack(to, Some(from), message);
        }
    }

    /// The node's planner gets what it holds of the other members' acks, each marked absent
    /// when silent past the spec's limit, and may compact and prune.
    pub fn feed_acks(&mut self, node: usize) {
        self.history_for(node);
        let limit_s = u64::from(self.spec.absence_limit_days) * DAY_S;
        let now_s = self.now.as_secs();
        let acks = self.history.acks[node]
            .iter()
            .map(|(&member, heard)| MemberAck {
                member,
                absent: now_s.saturating_sub(heard.heard_s) > limit_s,
                progress: heard
                    .progress
                    .iter()
                    .map(|(&(author, epoch), &next_seq)| AckedProgress {
                        author,
                        epoch,
                        next_seq,
                    })
                    .collect(),
            })
            .collect();
        self.handle(node, Event::Acks(acks));
    }

    /// `node` goes silent for `days`: cut off, and every other node last heard it that long
    /// ago. Past the spec's limit the others stop counting it.
    pub fn absent(&mut self, node: usize, days: u64) {
        self.history_for(node);
        self.isolate(node);
        let silent_since = self.now.as_secs().saturating_sub(days * DAY_S);
        let me = self.nodes[node].planner_me();
        for other in 0..self.nodes.len() {
            if other != node {
                let heard = self.history.acks[other].entry(me).or_default();
                heard.heard_s = heard.heard_s.min(silent_since);
            }
        }
        if days > u64::from(self.spec.absence_limit_days) {
            self.history.absent_now.insert(node);
        }
    }

    /// Every node acknowledges, the acks spread, and every planner gets them, twice, so a
    /// compaction's base is acknowledged and its tombstones can go.
    pub fn exchange_acks(&mut self) {
        for _ in 0..2 {
            for node in 0..self.nodes.len() {
                self.send_ack(node);
            }
            self.settle();
            for node in 0..self.nodes.len() {
                self.feed_acks(node);
            }
            self.settle();
        }
    }

    /// After `node` handled an event: notes the tombstones its index now covers, and which
    /// became settled.
    pub(crate) fn track_tombstones(&mut self, node: usize) {
        let fresh: Vec<FileRecord> = self.published[self.history.published_seen..]
            .iter()
            .filter(|record| record.deleted)
            .cloned()
            .collect();
        self.history.published_seen = self.published.len();
        self.history
            .tombstones
            .extend(fresh.into_iter().map(|record| Tombstone {
                record,
                committed: BTreeSet::new(),
                settled: false,
                missed: BTreeSet::new(),
            }));
        let planner = &self.nodes[node].planner;
        let counted: Vec<usize> = (0..self.nodes.len())
            .filter(|index| !self.history.absent_now.contains(index))
            .collect();
        for tombstone in &mut self.history.tombstones {
            let covered = planner
                .entry(&tombstone.record.path)
                .is_some_and(|entry| tombstone.record.version.seen_by(&entry.record.version));
            if covered {
                tombstone.committed.insert(node);
            }
            if tombstone.settled {
                continue;
            }
            tombstone.settled = counted
                .iter()
                .all(|index| tombstone.committed.contains(index));
            if tombstone.settled {
                tombstone.missed = self
                    .history
                    .absent_now
                    .difference(&tombstone.committed)
                    .copied()
                    .collect();
            }
        }
    }

    /// A path in `seen` that is no longer known was dropped: remember its version. Returns the
    /// resurrections among `known`: records strictly older than a dropped version.
    pub(crate) fn note_forgotten(
        &mut self,
        node: usize,
        known: &BTreeMap<NfcPath, VersionVector>,
    ) -> Vec<String> {
        self.history_for(node);
        let entry = &mut self.nodes[node];
        let dropped: Vec<NfcPath> = entry
            .seen_versions
            .keys()
            .filter(|path| !known.contains_key(*path))
            .cloned()
            .collect();
        let forgotten = &mut self.history.forgotten[node];
        for path in dropped {
            if let Some(version) = entry.seen_versions.remove(&path) {
                forgotten.insert(path, version);
            }
        }
        known
            .iter()
            .filter(|(path, version)| {
                forgotten.get(*path).is_some_and(|gone| {
                    version.compare(gone) == syncroh_core::index::VectorOrder::Lesser
                })
            })
            .map(|(path, version)| {
                format!(
                    "[{}] {}: {path} came back at {version:?}, older than the dropped {:?}",
                    self.steps, entry.name, forgotten[path]
                )
            })
            .collect()
    }

    /// The node lost its index or restarted from an older save: what it dropped is unknown.
    /// The node lost its index (decision 62), and with it the tombstones it had committed.
    pub(crate) fn tombstones_lost_by(&mut self, node: usize) {
        for tombstone in &mut self.history.tombstones {
            tombstone.committed.remove(&node);
        }
    }

    pub(crate) fn forget_dropped(&mut self, node: usize) {
        self.history_for(node);
        self.history.forgotten[node].clear();
    }
}
