// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which stored entries take effect, as a function of the set of stored entries only.
//!
//! - An entry is live when one of its parents is live (or the root signed it, or it is a late
//!   entry whose parent was pruned, `late.rs`) and none of its non-root signers is revoked by a
//!   counting revocation that the entry does not precede, unless a root-signed certificate
//!   after that revocation and before the entry restores the key.
//!   An entry held to an approval threshold (`threshold.rs`) needs instead the root's signature
//!   or at least its required number of eligible signers that are not revoked that way.
//! - A revocation counts when the root signed it (decision 50: root entries take precedence),
//!   when it is live, or when its parents are live and every revocation of its own signer that
//!   it does not precede is answered by it, i.e. revokes a signer of that revocation. The last
//!   case makes two admins who revoke each other on concurrent branches both revoked (fail
//!   closed); a revoked admin's other entries, removals and revocations included, are inert.
//! - Liveness and counting depend on each other, so the result is the well-founded fixpoint
//!   (alternating fixpoint). Revocations left undecided count, which fails closed.
//! - An entry signed by a rotated-away root that does not precede the rotation that counts
//!   for this device's pin, and every entry built on one, is neither live nor counting
//!   (`rotation.rs`).

use std::collections::BTreeSet;

use super::Log;
use crate::crypto::Fingerprint;

/// A set of entry indices.
#[derive(Clone, Default)]
pub(super) struct Bits(Vec<u64>);

impl Bits {
    pub(super) fn insert(&mut self, index: usize) {
        let word = index / 64;
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        self.0[word] |= 1 << (index % 64);
    }

    pub(super) fn contains(&self, index: usize) -> bool {
        self.0
            .get(index / 64)
            .is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    pub(super) fn union_with(&mut self, other: &Bits) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (mine, theirs) in self.0.iter_mut().zip(&other.0) {
            *mine |= theirs;
        }
    }

    pub(super) fn intersect_with(&mut self, other: &Bits) {
        self.0.truncate(other.0.len());
        for (mine, theirs) in self.0.iter_mut().zip(&other.0) {
            *mine &= theirs;
        }
    }

    pub(super) fn count(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len() * 64).filter(|&index| self.contains(index))
    }
}

impl Log {
    /// Recomputes liveness, counting revocations, live tips and, if needed, the head.
    pub(super) fn evaluate(&mut self) {
        self.tainted = self.tainted_entries();
        let mut low = BTreeSet::new();
        let high = loop {
            let high = self.counting_under(&low);
            let next_low = self.counting_under(&high);
            if next_low == low {
                break high;
            }
            low = next_low;
        };
        self.live = self.liveness(&high);
        self.counting = high;
        self.tips = self.live_tips();
        if !self.tips.contains(&self.head) {
            let from_head = self.tips.iter().find(|&&t| self.is_ancestor(self.head, t));
            self.head = *from_head.unwrap_or(&self.tips[0]);
        }
    }

    fn counting_under(&self, counting: &BTreeSet<usize>) -> BTreeSet<usize> {
        let live = self.liveness(counting);
        (0..self.nodes.len())
            .filter(|&r| !self.nodes[r].revokes.is_empty() && !self.tainted.contains(r))
            .filter(|&r| {
                let node = &self.nodes[r];
                node.root_signed
                    || live[r]
                    || self.parents_live(r, &live)
                        && node.signers.iter().all(|signer| {
                            self.revoking(signer, r, counting).all(|by| {
                                self.nodes[by]
                                    .signers
                                    .iter()
                                    .any(|s| node.revokes.contains(s))
                            })
                        })
            })
            .collect()
    }

    fn liveness(&self, counting: &BTreeSet<usize>) -> Vec<bool> {
        let mut live = vec![false; self.nodes.len()];
        live[0] = true;
        for index in 1..self.nodes.len() {
            let node = &self.nodes[index];
            live[index] = !self.tainted.contains(index)
                && (node.root_signed || self.parents_live(index, &live))
                && self.signers_hold(index, counting);
        }
        live
    }

    fn signers_hold(&self, index: usize, counting: &BTreeSet<usize>) -> bool {
        let node = &self.nodes[index];
        let unrevoked =
            |signer: &&Fingerprint| self.revoking(signer, index, counting).next().is_none();
        match &node.threshold {
            None => node.signers.iter().all(|signer| unrevoked(&signer)),
            Some(threshold) => {
                let holding = node.signers.iter().filter(unrevoked);
                node.root_signed || threshold.approvals(holding, false).complete()
            }
        }
    }

    /// A late entry's pruned parent counts as live: it was checked against the snapshot.
    fn parents_live(&self, index: usize, live: &[bool]) -> bool {
        let node = &self.nodes[index];
        node.late || node.parents.iter().any(|&parent| live[parent])
    }

    /// Counting revocations of `signer` that disable it at entry `at`.
    pub(super) fn revoking<'a>(
        &'a self,
        signer: &'a Fingerprint,
        at: usize,
        counting: &'a BTreeSet<usize>,
    ) -> impl Iterator<Item = usize> + 'a {
        counting.iter().copied().filter(move |&revocation| {
            self.nodes[revocation].revokes.contains(signer)
                && !self.is_ancestor(at, revocation)
                && !self.recertified(signer, revocation, at)
        })
    }

    /// Whether a root-signed certificate for `signer` lies after `revocation` and before `at`.
    fn recertified(&self, signer: &Fingerprint, revocation: usize, at: usize) -> bool {
        self.nodes[at].ancestors.iter().any(|cert| {
            self.nodes[cert].certifies.as_ref() == Some(signer)
                && self.is_ancestor(revocation, cert)
        })
    }

    fn live_tips(&self) -> Vec<usize> {
        let mut covered = Bits::default();
        for (index, node) in self.nodes.iter().enumerate() {
            if self.live[index] {
                for &parent in &node.parents {
                    covered.union_with(&self.nodes[parent].ancestors);
                }
            }
        }
        let mut tips: Vec<_> = (0..self.nodes.len())
            .filter(|&i| self.live[i] && !covered.contains(i))
            .collect();
        tips.sort_by_key(|&i| self.nodes[i].hash);
        tips
    }
}
