// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exchanging proposals (`crate::proposals`) between effective admins. A device that is an
//! admin sends a connected admin every open proposal when their session starts, and each
//! proposal it creates, approves or receives with new signatures; nobody else sends or takes
//! them. Every proposal is checked and merged under the log lock, so its head cannot move
//! meanwhile; the device that sees it complete appends its entry, and the log exchange spreads
//! it.

use std::sync::Arc;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Approvals, Entry, Log, LogHash};
use tracing::{debug, warn};

use super::session::Link;
use super::shared::LogUpdate;
use super::{SessionError, Shared, Transport, blocking};
use crate::proposals::{Admitted, Proposal, ProposalError, admit, now_s};
use crate::protocol::Message;

/// What became of a proposal this device made or approved.
#[derive(Debug)]
pub enum Submitted {
    /// It had every approval: its entry is in the log.
    Applied { entry: Entry, spec_changed: bool },
    /// It waits for more approvals.
    Open(Proposal, Approvals),
}

impl Transport {
    /// Takes in `entry`, signed here, as a new proposal on the head: appends it when its
    /// signatures already suffice, otherwise stores it and sends it to the connected admins.
    pub async fn propose(&self, entry: Entry) -> Result<Submitted, SessionError> {
        let proposal = Proposal::new(entry, now_s());
        self.shared.submit(proposal).await
    }

    /// Adds this device's signature to the open proposal `id`, then as [`Transport::propose`].
    pub async fn approve(&self, id: LogHash) -> Result<Submitted, SessionError> {
        let worker = self.shared.clone();
        let signed = blocking(move || -> Result<Proposal, SessionError> {
            let guard = worker.log.blocking_lock();
            let log = guard
                .as_ref()
                .ok_or(SessionError::Unexpected("no log yet"))?;
            let mut proposal = worker
                .open_proposals(log, now_s())?
                .into_iter()
                .find(|proposal| proposal.id().is_ok_and(|other| other == id))
                .ok_or(SessionError::NoProposal(id))?;
            let me = worker.device;
            if proposal
                .entry
                .signatures
                .entries()
                .iter()
                .any(|(s, _)| *s == me)
            {
                return Err(ProposalError::AlreadyApproved.into());
            }
            proposal.entry.sign(&worker.identity)?;
            Ok(proposal)
        })
        .await?;
        self.shared.submit(signed).await
    }

    /// The open proposals and the approvals each holds; closed ones are dropped from the store.
    pub async fn proposals(&self) -> Result<Vec<(Proposal, Approvals)>, SessionError> {
        let worker = self.shared.clone();
        blocking(move || {
            let guard = worker.log.blocking_lock();
            let Some(log) = guard.as_ref() else {
                return Ok(Vec::new());
            };
            let open = worker.open_proposals(log, now_s())?;
            Ok(open
                .into_iter()
                .filter_map(|proposal| {
                    let approvals = log.check_proposal(&proposal.entry).ok()?;
                    Some((proposal, approvals))
                })
                .collect())
        })
        .await
    }
}

impl Shared {
    /// A proposal made or approved here.
    async fn submit(self: &Arc<Self>, proposal: Proposal) -> Result<Submitted, SessionError> {
        let worker = self.clone();
        let (update, taken) = blocking(move || worker.take_proposal(proposal, now_s())).await;
        self.log_updated(update, false).await;
        match taken? {
            Admitted::Complete(entry) => Ok(Submitted::Applied {
                entry,
                spec_changed: update.spec_changed,
            }),
            Admitted::Open(proposal, approvals) => {
                self.send_proposal(&proposal, None, true);
                Ok(Submitted::Open(proposal, approvals))
            }
            Admitted::Unchanged => Err(ProposalError::AlreadyApproved.into()),
        }
    }

    /// A proposal from `peer`: taken only between effective admins. One that fails its checks
    /// (the head moved, it expired, a signature is bad) is dropped; only a store failure ends
    /// the session.
    pub(super) async fn receive_proposal(
        self: &Arc<Self>,
        peer: Fingerprint,
        proposal: Proposal,
    ) -> Result<(), SessionError> {
        let admins = self.trust().spec.admins.clone();
        if !admins.contains(&peer) || !admins.contains(&self.device) {
            warn!(%peer, "dropped a proposal: only effective admins exchange proposals");
            return Ok(());
        }
        let worker = self.clone();
        let (update, taken) = blocking(move || worker.take_proposal(proposal, now_s())).await;
        self.log_updated(update, true).await;
        match taken {
            Ok(Admitted::Open(proposal, _)) => {
                self.send_proposal(&proposal, Some(peer), false);
                self.emit(super::SessionEvent::ClusterChanged).await;
            }
            Ok(Admitted::Complete(_) | Admitted::Unchanged) => {}
            Err(SessionError::Store(error)) => return Err(error.into()),
            Err(error) => debug!(
                %peer,
                error = %crate::text::error_chain(&error),
                "dropped a proposal"
            ),
        }
        Ok(())
    }

    /// Sends this device's open proposals to `link`'s peer when both are effective admins:
    /// when the session starts, and again when the peer announces this device's head, so an
    /// admin that dropped one while its log lagged gets it. At most once per session and head
    /// of this device, so announcements cannot make it repeat.
    pub(super) async fn offer_proposals(self: &Arc<Self>, link: &Link) {
        let trust = self.trust();
        let admins = &trust.spec.admins;
        if !admins.contains(&link.peer) || !admins.contains(&self.device) {
            return;
        }
        let head = trust.heads.first().copied();
        {
            let mut offered = link
                .proposals_offered_at
                .lock()
                .expect("proposal offer lock poisoned");
            if *offered == head {
                return;
            }
            *offered = head;
        }
        let worker = self.clone();
        let open = blocking(move || {
            let guard = worker.log.blocking_lock();
            match guard.as_ref() {
                Some(log) => worker.open_proposals(log, now_s()),
                None => Ok(Vec::new()),
            }
        })
        .await;
        match open {
            Ok(open) => {
                for proposal in open {
                    let _ = link.offer(Message::Proposal(Box::new(proposal)));
                }
            }
            Err(error) => warn!(
                error = %crate::text::error_chain(&error),
                "reading open proposals"
            ),
        }
    }

    /// Blocking. Checks `proposal` and merges it with the stored copy under the log lock:
    /// stores an open one, appends a complete one's entry and drops its proposal.
    fn take_proposal(
        &self,
        proposal: Proposal,
        now_s: u64,
    ) -> (LogUpdate, Result<Admitted, SessionError>) {
        let mut guard = self.log.blocking_lock();
        let Some(log) = guard.as_mut() else {
            let error = SessionError::Unexpected("a proposal before enrollment");
            return (LogUpdate::default(), Err(error));
        };
        let open = match self.open_proposals(log, now_s) {
            Ok(open) => open,
            Err(error) => return (LogUpdate::default(), Err(error)),
        };
        let admitted = match admit(log, &open, proposal, now_s) {
            Ok(admitted) => admitted,
            Err(error) => return (LogUpdate::default(), Err(error.into())),
        };
        match &admitted {
            Admitted::Open(proposal, _) => {
                let stored = self.store.put_proposal(proposal);
                (
                    LogUpdate::default(),
                    stored.map(|()| admitted).map_err(Into::into),
                )
            }
            Admitted::Complete(entry) => {
                let (update, applied) = self.apply_entries_to(log, vec![entry.clone()]);
                let removed = entry
                    .hash()
                    .map_err(SessionError::from)
                    .and_then(|id| Ok(self.store.remove_proposals(&[id])?));
                (update, applied.and(removed).map(|()| admitted))
            }
            Admitted::Unchanged => (LogUpdate::default(), Ok(admitted)),
        }
    }

    /// Blocking. The stored proposals still open on `log`; the others are deleted.
    fn open_proposals(&self, log: &Log, now_s: u64) -> Result<Vec<Proposal>, SessionError> {
        let (open, closed): (Vec<_>, Vec<_>) = self
            .store
            .proposals()?
            .into_iter()
            .partition(|proposal| proposal.is_open(log, now_s));
        if !closed.is_empty() {
            let ids = closed
                .iter()
                .map(Proposal::id)
                .collect::<Result<Vec<_>, _>>()?;
            self.store.remove_proposals(&ids)?;
        }
        Ok(open)
    }

    /// Sends `proposal` to every connected effective admin but `except`: on the control
    /// queue for this device's own, on the relay queue (skipped when full) when passed on.
    fn send_proposal(&self, proposal: &Proposal, except: Option<Fingerprint>, own: bool) {
        let admins = self.trust().spec.admins.clone();
        if !admins.contains(&self.device) {
            return;
        }
        for link in self.links() {
            if !admins.contains(&link.peer) || Some(link.peer) == except {
                continue;
            }
            let message = Message::Proposal(Box::new(proposal.clone()));
            let _ = if own {
                link.push(message)
            } else {
                link.offer(message).map(drop)
            };
        }
    }
}
