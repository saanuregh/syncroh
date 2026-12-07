// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cluster changes that need more approvals than this admin's (plan M2 decisions 10-12):
//! `cluster apply` proposes them, `cluster approve` co-signs them (`crate::proposals`).

use syncroh_core::log::{Approvals, Entry, EntryBody, Log, LogError, LogHash, THRESHOLD_VERSION};
use syncroh_core::spec::ClusterSpec;

use super::control::Control;
use super::rotation::gate_below;
use super::{Node, NodeError};
use crate::proposals::Proposal;
use crate::transport::{Submitted, blocking};

/// What an apply or an approval did.
#[derive(Debug)]
pub enum ApplyOutcome {
    /// The entry is in the log.
    Applied(Entry),
    /// The change waits for more admins' approvals.
    Proposed(Proposal, Approvals),
}

impl Node {
    /// `cluster apply`: appends `spec` when this device's signature meets its threshold, as
    /// [`Node::apply_spec`]; otherwise proposes it to the other admins.
    pub async fn apply_or_propose(&self, spec: ClusterSpec) -> Result<ApplyOutcome, NodeError> {
        match self.apply_spec(spec.clone()).await {
            Err(NodeError::Log(LogError::NeedsApprovals { .. })) => self.propose(spec).await,
            other => other.map(ApplyOutcome::Applied),
        }
    }

    /// Signs `spec` on the head as a proposal. The proposed entry is version 2, so it passes
    /// the version gate first.
    pub async fn propose(&self, spec: ClusterSpec) -> Result<ApplyOutcome, NodeError> {
        crate::spec_rules::check(&spec).map_err(NodeError::SpecRefused)?;
        let gate = self.version_gate(spec.min_version.max(THRESHOLD_VERSION));
        let entry = {
            let _applying = self.applying.lock().await;
            let (store, root, key) = (self.store.clone(), self.root, self.key.clone());
            blocking(move || -> Result<Entry, NodeError> {
                let log = Log::verify_from_root(&root, &store.log_entries()?)?;
                gate_below(&log, spec.min_version.max(THRESHOLD_VERSION), gate)?;
                let mut entry = log.next_entry(EntryBody::SpecUpdate { spec })?;
                entry.sign(&key)?;
                Ok(entry)
            })
            .await?
        };
        let submitted = self.transport.propose(entry).await?;
        Ok(self.submitted(submitted))
    }

    /// The open proposals, with the approvals each holds.
    pub async fn proposals(&self) -> Result<Vec<(Proposal, Approvals)>, NodeError> {
        Ok(self.transport.proposals().await?)
    }

    /// `cluster approve`: adds this device's signature to proposal `id`, appending its entry
    /// once it has every approval it needs.
    pub async fn approve(&self, id: LogHash) -> Result<ApplyOutcome, NodeError> {
        let submitted = self.transport.approve(id).await?;
        Ok(self.submitted(submitted))
    }

    fn submitted(&self, submitted: Submitted) -> ApplyOutcome {
        match submitted {
            Submitted::Applied {
                entry,
                spec_changed,
            } => {
                if spec_changed {
                    let spec = self.transport.spec();
                    let _ = self.control.send(Control::SpecApplied(Box::new(spec)));
                }
                ApplyOutcome::Applied(entry)
            }
            Submitted::Open(proposal, approvals) => ApplyOutcome::Proposed(proposal, approvals),
        }
    }
}
