// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Proposals (plan M2 decision 10): a change that needs more admin approvals than one, kept
//! outside the membership log until it has them. A proposal is a log entry on the head at its
//! creation; admins add their signatures, which lie outside the entry hash, so the hash stays
//! its id. It is open until the head moves past its parent or it expires, and goes into the
//! log as soon as some device holds enough signatures. Only effective admins exchange them
//! (`transport::proposals`).

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Approvals, Entry, Log, LogError, LogHash};

/// How long a proposal stays open.
pub const PROPOSAL_LIFETIME_S: u64 = 7 * 24 * 60 * 60;
/// Open proposals kept per proposer; more are refused until one closes.
pub const MAX_OPEN_PER_PROPOSER: usize = 16;
/// How far in the future a received proposal's creation time may lie.
const CLOCK_SKEW_S: u64 = 10 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    /// The proposed entry, with every approval's signature; the first signer proposed it.
    pub entry: Entry,
    pub created_s: u64,
    pub expires_s: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ProposalError {
    #[error("the proposal expired")]
    Expired,
    #[error("the proposal's lifetime is not {PROPOSAL_LIFETIME_S} seconds from its creation")]
    BadLifetime,
    #[error("the proposal was created in the future")]
    FromTheFuture,
    #[error("{0} has {MAX_OPEN_PER_PROPOSER} open proposals already")]
    TooMany(Fingerprint),
    #[error("this device approved the proposal already")]
    AlreadyApproved,
    #[error(transparent)]
    Log(#[from] LogError),
}

/// What [`admit`] made of a proposal.
#[derive(Debug)]
pub enum Admitted {
    /// It brought nothing new.
    Unchanged,
    /// It is new, or brought signatures; store and pass on the merged proposal.
    Open(Proposal, Approvals),
    /// It has every approval it needs: append its entry to the log.
    Complete(Entry),
}

impl Proposal {
    /// A new proposal of `entry`, open for [`PROPOSAL_LIFETIME_S`] from `now_s`.
    pub fn new(entry: Entry, now_s: u64) -> Proposal {
        Proposal {
            entry,
            created_s: now_s,
            expires_s: now_s.saturating_add(PROPOSAL_LIFETIME_S),
        }
    }

    pub fn id(&self) -> Result<LogHash, LogError> {
        self.entry.hash()
    }

    pub fn proposer(&self) -> Option<Fingerprint> {
        self.entry
            .signatures
            .entries()
            .first()
            .map(|(signer, _)| *signer)
    }

    /// Open on `log` at `now_s`: not expired, and built on the head.
    pub fn is_open(&self, log: &Log, now_s: u64) -> bool {
        now_s < self.expires_s && self.entry.parent == log.head()
    }

    /// Adds the signatures in `from` by signers this proposal lacks; returns whether any.
    fn add_signatures(&mut self, from: &Entry) -> bool {
        let mut added = false;
        for (signer, signature) in from.signatures.entries() {
            let known = self
                .entry
                .signatures
                .entries()
                .iter()
                .any(|(s, _)| s == signer);
            if !known {
                self.entry.signatures.push(*signer, signature.clone());
                added = true;
            }
        }
        added
    }
}

/// Checks `incoming` against `log` at `now_s` and merges it with the stored copy among `open`
/// (the open proposals). Every signature must verify and come from the root or an effective
/// admin at the head; a new proposal must have a proper lifetime and a proposer with fewer
/// than [`MAX_OPEN_PER_PROPOSER`] open proposals.
pub fn admit(
    log: &Log,
    open: &[Proposal],
    incoming: Proposal,
    now_s: u64,
) -> Result<Admitted, ProposalError> {
    let id = incoming.id()?;
    let stored = open
        .iter()
        .find(|proposal| proposal.id().is_ok_and(|other| other == id));
    let (merged, changed) = match stored {
        Some(stored) => {
            let mut merged = stored.clone();
            let changed = merged.add_signatures(&incoming.entry);
            (merged, changed)
        }
        None => {
            check_lifetime(&incoming, now_s)?;
            if let Some(proposer) = incoming.proposer() {
                let theirs = open
                    .iter()
                    .filter(|proposal| proposal.proposer() == Some(proposer))
                    .count();
                if theirs >= MAX_OPEN_PER_PROPOSER {
                    return Err(ProposalError::TooMany(proposer));
                }
            }
            (incoming, true)
        }
    };
    if now_s >= merged.expires_s {
        return Err(ProposalError::Expired);
    }
    let approvals = log.check_proposal(&merged.entry)?;
    Ok(match (approvals.complete(), changed) {
        (true, _) => Admitted::Complete(merged.entry),
        (false, true) => Admitted::Open(merged, approvals),
        (false, false) => Admitted::Unchanged,
    })
}

fn check_lifetime(proposal: &Proposal, now_s: u64) -> Result<(), ProposalError> {
    if proposal.expires_s != proposal.created_s.saturating_add(PROPOSAL_LIFETIME_S) {
        return Err(ProposalError::BadLifetime);
    }
    if proposal.created_s > now_s.saturating_add(CLOCK_SKEW_S) {
        return Err(ProposalError::FromTheFuture);
    }
    if now_s >= proposal.expires_s {
        return Err(ProposalError::Expired);
    }
    Ok(())
}

/// Seconds since the Unix epoch; 0 for a clock before it.
pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
