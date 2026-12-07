// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fork arithmetic (decision 50): common ancestors of branches, what they grant together, and
//! the certificates a merge keeps.

use std::collections::{BTreeMap, BTreeSet};

use super::Log;
use crate::crypto::{Fingerprint, PublicKey};
use crate::spec::EffectiveSpec;

impl Log {
    /// Certificates on either branch, minus any that existed at a common ancestor and are gone
    /// on either branch. Certificates are only added by root-signed entries, so a root
    /// certificate on one branch survives the merge, and every revocation on either side holds.
    pub(super) fn merged_certificates(
        &self,
        first: usize,
        second: usize,
    ) -> BTreeMap<Fingerprint, PublicKey> {
        let (a, b) = (&self.nodes[first].state, &self.nodes[second].state);
        let mut certificates = a.certificates.clone();
        certificates.extend(b.certificates.clone());
        for common in self.newest_common_ancestors(&[first, second]) {
            for fp in self.nodes[common].state.certificates.keys() {
                if !a.certificates.contains_key(fp) || !b.certificates.contains_key(fp) {
                    certificates.remove(fp);
                }
            }
        }
        certificates
    }

    /// Intersects the effective specs of `tips` and of their newest common ancestors.
    pub(super) fn combined(&self, tips: &[usize]) -> EffectiveSpec {
        let mut effective = self.nodes[tips[0]].state.effective();
        if tips.len() > 1 {
            let points = tips[1..].iter().copied();
            for point in points.chain(self.newest_common_ancestors(tips)) {
                effective = effective.intersect(&self.nodes[point].state.effective());
            }
        }
        effective
    }

    /// Common ancestors that are not parents of another common ancestor, ordered by hash. The
    /// common set is closed under ancestry, so anything older is a parent of some member. A
    /// late entry (`late.rs`) shares no stored ancestor; the snapshot the log starts from
    /// stands in for its pruned ones.
    pub(super) fn newest_common_ancestors(&self, tips: &[usize]) -> Vec<usize> {
        let mut common = self.nodes[tips[0]].ancestors.clone();
        for &tip in &tips[1..] {
            common.intersect_with(&self.nodes[tip].ancestors);
        }
        if common.count() == 0 {
            return vec![0];
        }
        let older: BTreeSet<_> = common
            .iter()
            .flat_map(|i| self.nodes[i].parents.iter().copied())
            .collect();
        let mut newest: Vec<_> = common.iter().filter(|i| !older.contains(i)).collect();
        newest.sort_by_key(|&i| self.nodes[i].hash);
        newest
    }

    pub(super) fn is_ancestor(&self, ancestor: usize, of: usize) -> bool {
        self.nodes[of].ancestors.contains(ancestor)
    }
}
