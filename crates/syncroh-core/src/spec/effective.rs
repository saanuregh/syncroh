// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The spec a device enforces: names resolved, groups expanded, fork branches combined.

use std::collections::{BTreeMap, BTreeSet};

use super::{ClusterSpec, ENDPOINT_ID_LEN, PolicyFile};
use crate::crypto::Fingerprint;

/// The spec a device enforces, with names resolved to fingerprints and groups expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSpec {
    pub devices: BTreeMap<Fingerprint, EffectiveDevice>,
    /// Devices listed as admins that also hold a live root-signed admin certificate.
    pub admins: BTreeSet<Fingerprint>,
    pub folders: BTreeMap<String, EffectiveFolder>,
    pub approvals: u32,
    /// A request is allowed only when every set allows it. Outside a fork there is one set;
    /// during a fork there is one per branch and per common ancestor (decision 50).
    pub policy_sets: Vec<Vec<PolicyFile>>,
    /// [`ClusterSpec::absence_limit_days`]; during a fork the longest of the branches, so no
    /// branch stops counting a member sooner than it asked for.
    pub absence_limit_days: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveDevice {
    pub name: String,
    pub endpoint_id: [u8; ENDPOINT_ID_LEN],
    pub groups: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectiveFolder {
    pub members: BTreeSet<Fingerprint>,
    pub receive_only: BTreeSet<Fingerprint>,
    pub send_only: BTreeSet<Fingerprint>,
}

impl EffectiveSpec {
    pub(crate) fn resolve(spec: &ClusterSpec, certified: impl Fn(&Fingerprint) -> bool) -> Self {
        let fingerprint_of = |name: &String| spec.device(name).map(|device| device.fingerprint);
        let devices = spec
            .devices
            .iter()
            .map(|device| {
                let effective = EffectiveDevice {
                    name: device.name.clone(),
                    endpoint_id: device.endpoint_id,
                    groups: device.groups.iter().cloned().collect(),
                };
                (device.fingerprint, effective)
            })
            .collect();
        let folders = spec
            .folders
            .iter()
            .map(|folder| {
                let in_group = spec
                    .devices
                    .iter()
                    .filter(|device| device.groups.iter().any(|g| folder.groups.contains(g)))
                    .map(|device| device.fingerprint);
                let effective = EffectiveFolder {
                    members: folder
                        .devices
                        .iter()
                        .filter_map(fingerprint_of)
                        .chain(in_group)
                        .collect(),
                    receive_only: folder
                        .receive_only
                        .iter()
                        .filter_map(fingerprint_of)
                        .collect(),
                    send_only: folder.send_only.iter().filter_map(fingerprint_of).collect(),
                };
                (folder.id.clone(), effective)
            })
            .collect();
        EffectiveSpec {
            devices,
            admins: spec
                .admins
                .iter()
                .filter_map(fingerprint_of)
                .filter(|fingerprint| certified(fingerprint))
                .collect(),
            folders,
            approvals: spec.approvals,
            policy_sets: vec![spec.policies.clone()],
            absence_limit_days: spec.absence_limit_days,
        }
    }

    /// Keeps only what both sides grant and every restriction either side imposes. A device
    /// whose endpoint id differs between the sides is dropped, since the change is a removal of
    /// the old address plus an addition of the new one.
    pub(crate) fn intersect(&self, other: &EffectiveSpec) -> EffectiveSpec {
        let devices: BTreeMap<_, _> = self
            .devices
            .iter()
            .filter_map(|(fingerprint, mine)| {
                let theirs = other.devices.get(fingerprint)?;
                (mine.endpoint_id == theirs.endpoint_id).then(|| {
                    let device = EffectiveDevice {
                        name: mine.name.clone(),
                        endpoint_id: mine.endpoint_id,
                        groups: mine.groups.intersection(&theirs.groups).cloned().collect(),
                    };
                    (*fingerprint, device)
                })
            })
            .collect();
        let folders = self
            .folders
            .iter()
            .filter_map(|(id, mine)| {
                let theirs = other.folders.get(id)?;
                let members: BTreeSet<_> = mine
                    .members
                    .intersection(&theirs.members)
                    .filter(|fingerprint| devices.contains_key(fingerprint))
                    .copied()
                    .collect();
                let restricted = |mine: &BTreeSet<Fingerprint>, theirs| {
                    mine.union(theirs)
                        .filter(|fingerprint| members.contains(fingerprint))
                        .copied()
                        .collect()
                };
                let folder = EffectiveFolder {
                    receive_only: restricted(&mine.receive_only, &theirs.receive_only),
                    send_only: restricted(&mine.send_only, &theirs.send_only),
                    members,
                };
                Some((id.clone(), folder))
            })
            .collect();
        let mut policy_sets = self.policy_sets.clone();
        for set in &other.policy_sets {
            if !policy_sets.contains(set) {
                policy_sets.push(set.clone());
            }
        }
        EffectiveSpec {
            admins: self
                .admins
                .intersection(&other.admins)
                .filter(|fingerprint| devices.contains_key(fingerprint))
                .copied()
                .collect(),
            devices,
            folders,
            approvals: self.approvals.max(other.approvals),
            policy_sets,
            absence_limit_days: self.absence_limit_days.max(other.absence_limit_days),
        }
    }
}
