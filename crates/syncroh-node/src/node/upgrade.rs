// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Moving a cluster to a newer version (decision 22): the gate a cluster change that needs a
//! newer protocol must pass, and emptying the store archives that replaced data leaves.

use std::collections::BTreeMap;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::spec::EffectiveSpec;

use super::{Node, NodeError};
use crate::protocol::PROTOCOL_VERSION;
use crate::transport::blocking;

impl Node {
    /// Whether every member of the effective spec runs protocol `version` or later, as its
    /// last verified hello to this device announced; this device counts with its own
    /// version. Otherwise the names of the members that announced an older version or never
    /// sent this device a hello since it started, sorted.
    pub fn all_members_support(&self, version: u16) -> Result<(), Vec<String>> {
        let lagging = members_below(
            &self.transport.spec(),
            &self.device,
            &self.transport.peer_protocols(),
            version,
        );
        if lagging.is_empty() {
            Ok(())
        } else {
            Err(lagging)
        }
    }

    /// `store vacuum`: deletes the archived log entries and batches; returns how many rows.
    pub async fn vacuum_store(&self) -> Result<u64, NodeError> {
        let store = self.store.clone();
        Ok(blocking(move || store.vacuum_archives()).await?)
    }
}

/// The names of `spec`'s devices whose announced protocol is below `version` or unknown,
/// sorted; `me` announces [`PROTOCOL_VERSION`].
fn members_below(
    spec: &EffectiveSpec,
    me: &Fingerprint,
    announced: &BTreeMap<Fingerprint, u16>,
    version: u16,
) -> Vec<String> {
    let mut names: Vec<String> = spec
        .devices
        .iter()
        .filter(|(device, _)| {
            let runs = if *device == me {
                Some(PROTOCOL_VERSION)
            } else {
                announced.get(*device).copied()
            };
            runs.is_none_or(|runs| runs < version)
        })
        .map(|(_, device)| device.name.clone())
        .collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use syncroh_core::spec::{EffectiveDevice, EffectiveSpec};

    use super::*;

    fn fingerprint(byte: u8) -> Fingerprint {
        Fingerprint::from_bytes([byte; 48])
    }

    fn spec(names: &[(&str, u8)]) -> EffectiveSpec {
        EffectiveSpec {
            devices: names
                .iter()
                .map(|(name, byte)| {
                    let device = EffectiveDevice {
                        name: (*name).to_owned(),
                        endpoint_id: [*byte; 32],
                        groups: BTreeSet::new(),
                    };
                    (fingerprint(*byte), device)
                })
                .collect(),
            admins: BTreeSet::new(),
            folders: BTreeMap::new(),
            approvals: 1,
            policy_sets: vec![Vec::new()],
            absence_limit_days: syncroh_core::spec::DEFAULT_ABSENCE_LIMIT_DAYS,
        }
    }

    /// A change needing protocol 2 waits for the members that announced protocol 1 and for
    /// those never heard from; this device counts as its own build's version.
    #[test]
    fn gate_names_members_on_older_or_unknown_versions() {
        let members = spec(&[("me", 1), ("nas", 2), ("old", 3), ("tv", 4), ("silent", 5)]);
        let announced = BTreeMap::from([
            (fingerprint(2), 2),
            (fingerprint(3), 1),
            (fingerprint(4), 1),
        ]);
        assert_eq!(
            members_below(&members, &fingerprint(1), &announced, 2),
            ["old", "silent", "tv"]
        );
        assert_eq!(
            members_below(&members, &fingerprint(1), &announced, 1),
            ["silent"]
        );

        let all = BTreeMap::from([
            (fingerprint(2), 2),
            (fingerprint(3), 2),
            (fingerprint(4), PROTOCOL_VERSION + 1),
            (fingerprint(5), 2),
        ]);
        assert!(members_below(&members, &fingerprint(1), &all, 2).is_empty());
        assert_eq!(
            members_below(&members, &fingerprint(1), &all, PROTOCOL_VERSION + 1),
            ["me", "nas", "old", "silent"]
        );
        // A device announced but no longer in the spec does not count.
        let gone = BTreeMap::from([(fingerprint(9), 1)]);
        assert!(members_below(&members, &fingerprint(1), &gone, 1).contains(&"nas".to_owned()));
        assert!(members_below(&spec(&[("me", 1)]), &fingerprint(1), &gone, 2).is_empty());
    }
}
