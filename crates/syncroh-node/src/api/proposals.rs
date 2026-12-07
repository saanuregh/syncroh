// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! API answers for changes that may need more admins' approvals: applies, the proposal list
//! and approvals.

use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Approvals, LogHash};
use syncroh_core::spec::ClusterSpec;

use super::handlers::{Answer, failed, log};
use super::{ProposalRow, Reply, fingerprint_text};
use crate::node::{ApplyOutcome, Node};
use crate::proposals::Proposal;

/// Applies `spec`, or proposes it when it needs more approvals than this admin's.
pub(super) async fn apply_or_propose(node: &Node, spec: ClusterSpec) -> Answer {
    let outcome = node.apply_or_propose(spec).await.map_err(failed)?;
    answer(node, outcome).await
}

/// `cluster apply`: as [`apply_or_propose`], but a merge while cluster changes are frozen.
pub(super) async fn apply_or_merge(node: &Node, spec: ClusterSpec) -> Answer {
    let outcome = node.apply_or_merge(spec).await.map_err(failed)?;
    answer(node, outcome).await
}

pub(super) async fn list(node: &Node) -> Answer {
    let proposals = node.proposals().await.map_err(failed)?;
    let names = log(node).await?.head_spec();
    let rows = proposals
        .iter()
        .map(|(proposal, approvals)| row(&names, proposal, *approvals))
        .collect::<Result<_, _>>()?;
    Ok(Reply::Proposals(rows))
}

pub(super) async fn approve(node: &Node, id: LogHash) -> Answer {
    let outcome = node.approve(id).await.map_err(failed)?;
    answer(node, outcome).await
}

async fn answer(node: &Node, outcome: ApplyOutcome) -> Answer {
    match outcome {
        ApplyOutcome::Applied(entry) => Ok(Reply::Applied {
            entries: 1,
            head: entry.hash().map_err(failed)?.to_string(),
        }),
        ApplyOutcome::Proposed(proposal, approvals) => {
            let names = log(node).await?.head_spec();
            Ok(Reply::Proposed(row(&names, &proposal, approvals)?))
        }
    }
}

fn row(
    names: &ClusterSpec,
    proposal: &Proposal,
    approvals: Approvals,
) -> Result<ProposalRow, super::ApiError> {
    let name = |fingerprint: &Fingerprint| {
        names
            .devices
            .iter()
            .find(|device| device.fingerprint == *fingerprint)
            .map_or_else(
                || fingerprint_text(fingerprint),
                |device| device.name.clone(),
            )
    };
    let signers: Vec<String> = proposal
        .entry
        .signatures
        .entries()
        .iter()
        .map(|(signer, _)| name(signer))
        .collect();
    Ok(ProposalRow {
        id: proposal.id().map_err(failed)?,
        proposer: signers.first().cloned().unwrap_or_default(),
        signers,
        approvals: approvals.signed,
        required: approvals.required,
        created_s: proposal.created_s,
        expires_s: proposal.expires_s,
        body: proposal.entry.body.clone(),
    })
}
