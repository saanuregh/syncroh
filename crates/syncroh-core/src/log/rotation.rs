// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Root rotation (plan M2 decisions 7-9). A `RootRotate` entry, signed by the branch's root and
//! the new root, makes the new root that branch's root. It also revokes the old root key the
//! way a counting revocation does: an entry the old root signed is stale when it precedes none
//! of the rotations away from that root, and every entry built on a stale one is inert.
//!
//! Which rotations count depends on this device's pin (plan M2 decision 8, protection starts
//! at re-pin). Pinned to a rotated root, only the rotations on the chain from genesis to the
//! pin count for the roots that chain rotated away from: a holder of a leaked old root, who
//! signs entries and a rotation of its own on a branch that forks before the real one, gets
//! only stale entries there. Pinned to a root nothing rotated away from yet (the genesis
//! root, say), an old-root entry stays live when it precedes any rotation from its root, so a
//! leaked old root cannot make the real rotation inert, but two rotations not ordered by
//! ancestry stay live as competing branches, which freeze cluster changes like any fork until
//! one side's root signs a merge.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::liveness::Bits;
use super::rules::{check_signatures, signers};
use super::{Entry, EntryBody, Log, LogError, LogHash, TrustState};
use crate::crypto::{Fingerprint, PublicKey};
use crate::spec::ClusterSpec;

/// The protocol version a rotation needs from every member, and raises the spec's
/// `min_version` to.
pub const ROTATION_VERSION: u32 = 2;

/// A rotation's signatures: each from `old` or `new`, and both present.
pub(super) fn check_rotation_signatures(
    entry: &Entry,
    hash: LogHash,
    old: &PublicKey,
    new: &PublicKey,
) -> Result<(), LogError> {
    check_signatures(entry, hash, &signers([old, new]))?;
    let signed = |key: &PublicKey| {
        let signer = key.fingerprint();
        entry
            .signatures
            .entries()
            .iter()
            .any(|(fp, _)| *fp == signer)
    };
    if !signed(old) || !signed(new) {
        return Err(LogError::RotationNeedsBothRoots);
    }
    Ok(())
}

impl Log {
    /// The genesis root's fingerprint: the cluster ID, which never changes.
    pub fn cluster_id(&self) -> Fingerprint {
        self.cluster_id
    }

    /// The root on this device's head branch.
    pub fn head_root(&self) -> Fingerprint {
        self.nodes[self.head].state.root.fingerprint()
    }

    /// Accepts `pin` when it is the genesis root, a root the snapshot this log starts from
    /// rotated to, or the new root of a live rotation.
    pub fn check_pin(&self, pin: &Fingerprint) -> Result<(), LogError> {
        let reached = self.nodes.iter().enumerate().any(|(index, node)| {
            self.live[index]
                && matches!(&node.entry.body, EntryBody::RootRotate { new_root }
                    if new_root.fingerprint() == *pin)
        });
        if *pin == self.cluster_id() || reached || self.base_roots().any(|root| root == *pin) {
            Ok(())
        } else {
            Err(LogError::WrongRoot {
                pinned: *pin,
                found: self.cluster_id(),
            })
        }
    }

    /// Whether two live branch heads carry rotations not ordered by ancestry.
    pub fn competing_rotations(&self) -> bool {
        let rotations: Vec<usize> = self
            .tips
            .iter()
            .filter_map(|&tip| self.nodes[tip].state.rotation)
            .collect();
        rotations.iter().enumerate().any(|(position, &a)| {
            rotations[position + 1..]
                .iter()
                .any(|&b| !self.is_ancestor(a, b) && !self.is_ancestor(b, a))
        })
    }

    /// The branch state after rotation `entry` on entry `parent`.
    pub(super) fn rotated_state(
        &self,
        entry: &Entry,
        hash: LogHash,
        parent: usize,
        new_root: &PublicKey,
    ) -> Result<TrustState, LogError> {
        let state = &self.nodes[parent].state;
        check_rotation_signatures(entry, hash, &state.root, new_root)?;
        let new = new_root.fingerprint();
        if self.roots_on_branch(parent).any(|root| root == new) {
            return Err(LogError::RootReused(new));
        }
        let mut next = state.clone();
        next.root = new_root.clone();
        next.rotation = Some(self.nodes.len());
        let spec: &mut ClusterSpec = Arc::make_mut(&mut next.spec);
        spec.min_version = spec.min_version.max(ROTATION_VERSION);
        Ok(next)
    }

    /// For a merge of `first` and `second`: the parent whose rotation is the newer, and
    /// whether the two rotations compete. Competing rotations merge only when one side's root
    /// signs the merge; that side is returned, and the merge takes its state alone.
    pub(super) fn merge_side(
        &self,
        entry: &Entry,
        first: usize,
        second: usize,
    ) -> Result<(usize, bool), LogError> {
        let (a, b) = (&self.nodes[first].state, &self.nodes[second].state);
        match (a.rotation, b.rotation) {
            (x, y) if x == y => Ok((first, false)),
            (_, None) => Ok((first, false)),
            (None, Some(_)) => Ok((second, false)),
            (Some(x), Some(y)) if self.is_ancestor(x, y) => Ok((second, false)),
            (Some(x), Some(y)) if self.is_ancestor(y, x) => Ok((first, false)),
            _ => {
                let signed_by = |side: usize| {
                    let root = self.nodes[side].state.root.fingerprint();
                    entry.signatures.entries().iter().any(|(fp, _)| *fp == root)
                };
                match (signed_by(first), signed_by(second)) {
                    (true, false) => Ok((first, true)),
                    (false, true) => Ok((second, true)),
                    _ => Err(LogError::CompetingRotations),
                }
            }
        }
    }

    /// For each root the pin's rotation chain rotated away from, the chain's rotation away
    /// from it: empty when pinned to the genesis root or before the pinned root is reached.
    fn trusted_rotations(&self) -> BTreeMap<Fingerprint, usize> {
        let mut trusted = BTreeMap::new();
        let Some(pin) = self.pin else {
            return trusted;
        };
        let pinned = (0..self.nodes.len())
            .filter(|&index| {
                matches!(&self.nodes[index].entry.body, EntryBody::RootRotate { new_root }
                    if new_root.fingerprint() == pin)
            })
            .min_by_key(|&index| self.nodes[index].hash);
        let mut next = pinned;
        while let Some(rotation) = next {
            let node = &self.nodes[rotation];
            trusted.insert(node.root, rotation);
            next = self.previous_rotation(rotation);
        }
        trusted
    }

    /// Stale entries and every entry built on one. A root-signed entry is stale when its root
    /// was rotated away from and it does not precede that rotation: on a device pinned to a
    /// rotated root, the rotation on the pin's chain; otherwise any rotation from that root.
    /// A merge of competing rotations is built only on the side whose root signed it.
    pub(super) fn tainted_entries(&self) -> Bits {
        let rotations: Vec<(Fingerprint, usize)> = (0..self.nodes.len())
            .filter_map(|index| Some((self.nodes[index].rotates_from?, index)))
            .collect();
        let mut tainted = Bits::default();
        if rotations.is_empty() {
            return tainted;
        }
        let trusted = self.trusted_rotations();
        for (index, node) in self.nodes.iter().enumerate() {
            let stale = node.root_signed
                && match trusted.get(&node.root) {
                    Some(&rotation) => !self.is_ancestor(index, rotation),
                    None => {
                        let mut away = rotations
                            .iter()
                            .filter(|(from, _)| *from == node.root)
                            .peekable();
                        away.peek().is_some() && !away.any(|&(_, r)| self.is_ancestor(index, r))
                    }
                };
            let built_on_stale = match node.resolves_toward {
                Some(side) => tainted.contains(side),
                None => node.parents.iter().any(|&parent| tainted.contains(parent)),
            };
            if stale || built_on_stale {
                tainted.insert(index);
            }
        }
        tainted
    }

    /// The genesis root and every root rotated to on the way to entry `at`.
    fn roots_on_branch(&self, at: usize) -> impl Iterator<Item = Fingerprint> + '_ {
        let stored = self.nodes[at].ancestors.iter().filter_map(|index| {
            match &self.nodes[index].entry.body {
                EntryBody::Genesis { root, .. } => Some(root.fingerprint()),
                EntryBody::RootRotate { new_root } => Some(new_root.fingerprint()),
                _ => None,
            }
        });
        self.base_roots().chain(stored)
    }

    /// The stored rotations on entry `at`'s branch that lead to its root, oldest first.
    pub(super) fn rotation_chain(&self, at: usize) -> Vec<usize> {
        let mut chain = Vec::new();
        let mut next = self.nodes[at].state.rotation;
        while let Some(rotation) = next {
            chain.push(rotation);
            next = self.previous_rotation(rotation);
        }
        chain.reverse();
        chain
    }

    fn previous_rotation(&self, rotation: usize) -> Option<usize> {
        let parent = *self.nodes[rotation].parents.first()?;
        self.nodes[parent].state.rotation
    }

    /// The roots, oldest first, from the genesis root to entry `at`'s root.
    pub(super) fn root_chain(&self, at: usize) -> Vec<Fingerprint> {
        let pruned: Vec<Fingerprint> = match self.base {
            None => vec![self.cluster_id],
            Some(_) => self.base_roots().collect(),
        };
        let stored = self.rotation_chain(at).into_iter();
        pruned
            .into_iter()
            .chain(stored.map(|index| self.nodes[index].state.root.fingerprint()))
            .collect()
    }
}
