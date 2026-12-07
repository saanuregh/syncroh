// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Spec changes as a cluster sees them: each device learns a new spec at its own time, from
//! the membership log, so for a while devices judge batches under different specs.

use crate::planner_support::*;
use crate::sim::{Sim, Work};

/// What a spec restricts beyond letting every member read and write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpecSettings {
    receive_only: BTreeSet<Fingerprint>,
    /// Never a receive-only device: the spec forbids both.
    pub(crate) send_only: BTreeSet<Fingerprint>,
    /// Devices a user policy forbids to write or delete paths starting with `d`.
    forbid_d: BTreeSet<Fingerprint>,
    /// A user policy file that does not parse, so devices deny everything (C10).
    broken: bool,
}

impl SpecSettings {
    /// The world's spec: only `nas` is receive-only.
    pub(crate) fn base(world: &World) -> SpecSettings {
        let spec = world.spec(Vec::new());
        SpecSettings {
            receive_only: spec.folders[FOLDER].receive_only.clone(),
            send_only: BTreeSet::new(),
            forbid_d: BTreeSet::new(),
            broken: false,
        }
    }

    fn build(&self, world: &World) -> EffectiveSpec {
        let mut policies: Vec<PolicyFile> = self
            .forbid_d
            .iter()
            .map(|device| PolicyFile {
                name: format!("forbid-{}.cedar", &device.to_string()[..8]),
                source: format!(
                    r#"forbid (principal == Device::"{device}", action in [Action::"Write", Action::"Delete"], resource)
                    when {{ context.path like "d*" }};"#
                ),
            })
            .collect();
        if self.broken {
            policies.push(PolicyFile {
                name: "broken.cedar".to_owned(),
                source: "forbid (principal, action, resource)\n".to_owned(),
            });
        }
        let mut spec = world.spec(policies);
        let folder = spec.folders.get_mut(FOLDER).unwrap();
        folder.receive_only = self.receive_only.clone();
        folder.send_only = self.send_only.clone();
        spec
    }
}

#[derive(Clone, Copy, Debug)]
pub enum SpecChange {
    /// The node becomes receive-only, or may write again; not while it is send-only.
    ReceiveOnly { node: usize },
    /// The node becomes send-only, or applies incoming changes again; not while it is
    /// receive-only.
    SendOnly { node: usize },
    /// A user policy starts or stops forbidding the node to write paths starting with `d`.
    ForbidD { node: usize },
    /// A policy file that does not parse is added or fixed.
    Broken,
}

impl Sim {
    /// Publishes a spec with `change`; each node learns it at a random later time.
    pub fn change_spec(&mut self, change: SpecChange) {
        let mut settings = self.spec_settings.clone();
        let toggle = |set: &mut BTreeSet<Fingerprint>, device: Fingerprint| {
            if !set.remove(&device) {
                set.insert(device);
            }
        };
        match change {
            SpecChange::ReceiveOnly { node } => {
                let device = self.nodes[node].planner_me();
                if settings.send_only.contains(&device) {
                    return;
                }
                toggle(&mut settings.receive_only, device);
                if settings.receive_only.contains(&device) {
                    self.lost_write.push((DeviceShort::of(&device), true));
                }
            }
            SpecChange::ForbidD { node } => {
                let device = self.nodes[node].planner_me();
                toggle(&mut settings.forbid_d, device);
                if settings.forbid_d.contains(&device) {
                    self.lost_write.push((DeviceShort::of(&device), false));
                }
            }
            SpecChange::SendOnly { node } => {
                let device = self.nodes[node].planner_me();
                if settings.receive_only.contains(&device) {
                    return;
                }
                toggle(&mut settings.send_only, device);
            }
            SpecChange::Broken => settings.broken = !settings.broken,
        }
        let version = self.publish_spec(settings);
        for node in 0..self.nodes.len() {
            self.queue.push(Work::Spec { node, version });
        }
    }

    /// Ends every spec change with a last spec, which every node runs at once: the starting
    /// one, except that a device any spec let write keeps writing. A device that accepted a
    /// batch under a spec that let its author write keeps it after a later spec takes that
    /// right away, while devices that learned the later spec first refuse it; that divergence
    /// is by design (decision 51 checks the author when a batch arrives), so the runs end on
    /// a spec under which every batch once accepted is acceptable everywhere. Send-only
    /// devices stay send-only: no device refuses anything for it.
    pub fn end_spec_changes(&mut self) {
        let mut last = SpecSettings::base(&self.world);
        last.send_only = self.spec_settings.send_only.clone();
        for spec in &self.specs {
            let receive_only = &spec.folders[FOLDER].receive_only;
            last.receive_only
                .retain(|device| receive_only.contains(device));
        }
        if self.spec_settings != last {
            self.publish_spec(last);
        }
        let latest = self.specs.len() - 1;
        for node in 0..self.nodes.len() {
            self.deliver_spec(node, latest);
        }
    }

    /// Every node runs `spec` from now on.
    pub fn set_spec(&mut self, spec: EffectiveSpec) {
        self.specs.push(spec.clone());
        self.spec = spec;
        let latest = self.specs.len() - 1;
        for node in 0..self.nodes.len() {
            self.deliver_spec(node, latest);
        }
    }

    fn publish_spec(&mut self, settings: SpecSettings) -> usize {
        let spec = settings.build(&self.world);
        self.spec_settings = settings;
        self.specs.push(spec.clone());
        self.spec = spec;
        self.specs.len() - 1
    }

    /// The node learns spec `version`, unless it already runs a newer one.
    pub(crate) fn deliver_spec(&mut self, node: usize, version: usize) {
        if version <= self.nodes[node].spec_version {
            return;
        }
        self.nodes[node].spec_version = version;
        let spec = self.specs[version].clone();
        self.handle(node, Event::SpecChanged(spec));
    }

    /// Whether `record`'s author lost write access to its path during the run.
    pub fn lost_write(&self, record: &FileRecord) -> bool {
        self.lost_write.iter().any(|(device, everywhere)| {
            *device == record.modified_by && (*everywhere || record.path.as_str().starts_with('d'))
        })
    }

    /// Whether an author published at `path` and later lost write access to it. Devices merge
    /// that author's content under the spec they run (decision 50: it never wins once the
    /// author may not write), and learn a spec at different times, so such paths may end on
    /// different records or without a losing version; the checks leave them out.
    pub fn revoked_at(&self, path: &NfcPath) -> bool {
        self.published
            .iter()
            .any(|record| &record.path == path && self.lost_write(record))
    }
}
