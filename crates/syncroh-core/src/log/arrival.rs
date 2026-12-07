// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How an arriving entry is placed among the stored ones, checked against its branch and
//! stored.

use super::entry::check_version;
use super::late::Place;
use super::liveness::Bits;
use super::threshold::node_approvals;
use super::{Entry, EntryBody, Log, LogError, LogHash, Node};

impl Log {
    /// Stores a statically valid entry that meets its threshold. `stored` marks an entry read
    /// back from this device's store, which it accepted before (`late.rs`).
    pub(super) fn insert(&mut self, entry: Entry, stored: bool) -> Result<Inserted, LogError> {
        let (node, extends_head) = match self.prepare(entry, stored)? {
            Prepared::Node(node, extends_head) => (node, extends_head),
            Prepared::Known => return Ok(Inserted::Known),
            Prepared::Refused(hash) => {
                self.refused_late.insert(hash);
                return Ok(Inserted::Refused);
            }
            Prepared::Unplaced => return Ok(Inserted::Unplaced),
        };
        let approvals = node_approvals(&node);
        if !approvals.complete() {
            return Err(LogError::NeedsApprovals {
                kind: node.entry.body.kind(),
                signed: approvals.signed,
                required: approvals.required,
            });
        }
        let index = self.nodes.len();
        self.index.insert(node.hash, index);
        self.nodes.push(*node);
        if extends_head {
            self.head = index;
        }
        Ok(Inserted::Stored(index, extends_head))
    }

    /// Checks `entry` against its own branch, apart from its threshold, and builds its node.
    pub(super) fn prepare(&self, entry: Entry, stored: bool) -> Result<Prepared, LogError> {
        check_version(entry.version)?;
        let hash = entry.hash()?;
        if self.knows(&hash) {
            return Ok(Prepared::Known);
        }
        let parents = match self.place(&entry, stored)? {
            Place::Parents(parents) => parents,
            Place::Late => return self.prepare_late(entry, hash),
            Place::Unplaced => return Ok(Prepared::Unplaced),
        };
        let extends_head = parents.contains(&self.head);
        self.check_caps(&entry.body, parents[0], extends_head)?;
        let node = self.build_node(entry, hash, parents.clone(), &parents)?;
        Ok(Prepared::Node(Box::new(node), extends_head))
    }

    /// The node for `entry` with these `parents`, its state built on `state_parents`: the
    /// same, except for a late entry, which has no parents and builds on the snapshot.
    pub(super) fn build_node(
        &self,
        entry: Entry,
        hash: LogHash,
        parents: Vec<usize>,
        state_parents: &[usize],
    ) -> Result<Node, LogError> {
        let (state, revokes, threshold) = self.next_state(&entry, hash, state_parents)?;
        let (root, rotates_from) = match &entry.body {
            EntryBody::RootRotate { .. } => {
                let old = self.nodes[state_parents[0]].state.root.fingerprint();
                (old, Some(old))
            }
            _ => (state.root.fingerprint(), None),
        };
        let resolves_toward = match &entry.body {
            EntryBody::Merge { .. } if parents.len() == 2 => {
                match self.merge_side(&entry, parents[0], parents[1])? {
                    (side, true) => Some(side),
                    (_, false) => None,
                }
            }
            _ => None,
        };
        let new_root = state.root.fingerprint();
        let mut ancestors = Bits::default();
        for &parent in &parents {
            ancestors.union_with(&self.nodes[parent].ancestors);
        }
        ancestors.insert(self.nodes.len());
        let signer_list = entry.signatures.entries().iter().map(|(fp, _)| *fp);
        let certifies = match &entry.body {
            EntryBody::AdminCert { device, .. } => Some(*device),
            _ => None,
        };
        Ok(Node {
            hash,
            root,
            root_signed: signer_list.clone().any(|fp| fp == root),
            signers: signer_list
                .filter(|fp| *fp != root && *fp != new_root)
                .collect(),
            rotates_from,
            resolves_toward,
            late: parents.is_empty(),
            entry,
            parents,
            ancestors,
            state,
            revokes,
            certifies,
            threshold,
        })
    }
}

pub(super) enum Inserted {
    Stored(usize, bool),
    Known,
    Refused,
    Unplaced,
}

pub(super) enum Prepared {
    /// The node and whether it extends the head.
    Node(Box<Node>, bool),
    Known,
    /// A refused late entry, by hash.
    Refused(LogHash),
    Unplaced,
}
