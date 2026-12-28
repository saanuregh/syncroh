// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Passing signed acknowledgements (M2 decision 3) between members, like pushed batches: an
//! acknowledgement whose acker is a member of its folder is stored (progress only for authors
//! the spec lists), and when it is new there, having raised a stored value or been signed
//! after the latest stored one, it goes on to every other connected peer that may read the
//! folder. A device passes the same acknowledgement on at most once, so none circles
//! forever. When a session starts, each side sends the latest acknowledgement it holds of
//! every member of every folder the peer may read, up to [`MAX_OFFERED_ACKS`].

use std::sync::Arc;

use syncroh_core::ack::SignedAck;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::spec::EffectiveSpec;
use tracing::{debug, warn};

use super::session::Link;
use super::{SessionError, SessionEvent, Shared, Transport, blocking};
use crate::proposals::now_s;
use crate::protocol::Message;

/// Stored acknowledgements one side sends when a session starts.
pub const MAX_OFFERED_ACKS: usize = 1024;

impl Transport {
    /// Stores this device's own acknowledgement and sends it to every connected peer that may
    /// read its folder. Returns whether it raised what was stored.
    pub async fn publish_ack(&self, ack: SignedAck) -> Result<bool, SessionError> {
        self.shared.take_ack(None, ack).await
    }
}

impl Shared {
    /// An acknowledgement from `peer`. One for a folder the peer may not read, or that fails
    /// its checks (signature, cluster, membership), is dropped; only a store failure ends
    /// the session.
    pub(super) async fn receive_ack(
        self: &Arc<Self>,
        peer: Fingerprint,
        ack: SignedAck,
    ) -> Result<(), SessionError> {
        if !self.may_read(&peer, &ack.folder) {
            warn!(%peer, folder = ack.folder, "dropped an acknowledgement for a folder the peer may not read");
            return Ok(());
        }
        match self.take_ack(Some(peer), ack).await {
            Ok(_) => Ok(()),
            Err(SessionError::Store(error)) => Err(error.into()),
            Err(error) => {
                debug!(%peer, error = %crate::text::error_chain(&error), "dropped an acknowledgement");
                Ok(())
            }
        }
    }

    async fn take_ack(
        self: &Arc<Self>,
        from: Option<Fingerprint>,
        ack: SignedAck,
    ) -> Result<bool, SessionError> {
        ack.check(&self.cluster_id(), &self.trust().spec)?;
        let (shared, stored) = (self.clone(), ack.clone());
        let trust = self.trust();
        let raised = blocking(move || {
            shared.store.put_ack(&stored, now_s(), |author| {
                trust.spec.devices.contains_key(author)
            })
        })
        .await?;
        if raised {
            self.pass_on(&ack, from);
            if from.is_some() {
                let folder = ack.folder;
                self.emit(SessionEvent::AcksChanged { folder }).await;
            }
        }
        Ok(raised)
    }

    /// Sends `ack` to every connected peer that may read its folder, but its acker and the
    /// peer it came from: on the control queue for this device's own, on the relay queue
    /// (skipped when full) when passed on.
    fn pass_on(&self, ack: &SignedAck, from: Option<Fingerprint>) {
        let trust = self.trust();
        for link in self.links() {
            if Some(link.peer) == from
                || link.peer == ack.acker
                || !trust.may_read(&link.peer, &ack.folder)
            {
                continue;
            }
            let message = Message::Ack(Box::new(ack.clone()));
            let _ = match from {
                None => link.push(message),
                Some(_) => link.offer(message).map(drop),
            };
        }
    }

    /// Sends `link`'s peer the latest stored acknowledgement of each member of every folder it
    /// may read, but its own. They are read here and queued for answering from a task that
    /// holds only the link, so the store is not held past the session's setup.
    pub(super) async fn offer_acks(self: &Arc<Self>, link: &Arc<Link>) {
        let trust = self.trust();
        let folders: Vec<String> = trust
            .spec
            .folders
            .keys()
            .filter(|folder| trust.may_read(&link.peer, folder))
            .cloned()
            .collect();
        let shared = self.clone();
        let stored = blocking(move || {
            let mut acks = Vec::new();
            for folder in folders {
                acks.extend(shared.store.folder_acks(&folder)?);
            }
            Ok::<_, crate::store::StoreError>(acks)
        })
        .await;
        let acks = match stored {
            Ok(acks) => acks,
            Err(error) => {
                warn!(error = %crate::text::error_chain(&error), "reading stored acknowledgements");
                return;
            }
        };
        // Stored ones verified when they came; only membership may have changed since.
        let offered: Vec<SignedAck> = acks
            .into_iter()
            .filter(|stored| stored.acker != link.peer)
            .filter(|stored| is_member(&trust.spec, &stored.latest.folder, &stored.acker))
            .take(MAX_OFFERED_ACKS)
            .map(|stored| stored.latest)
            .collect();
        let link = link.clone();
        tokio::spawn(async move {
            for ack in offered {
                if link.answer(Message::Ack(Box::new(ack))).await.is_err() {
                    return;
                }
            }
        });
    }

    /// After a spec change, drops the stored acknowledgements of devices that are no longer
    /// members of the folder.
    pub(super) async fn prune_acks(self: &Arc<Self>) {
        let spec = self.trust().spec.clone();
        let shared = self.clone();
        let pruned = blocking(move || {
            shared
                .store
                .retain_acks(|folder, acker| is_member(&spec, folder, acker))
        })
        .await;
        if let Err(error) = pruned {
            warn!(error = %crate::text::error_chain(&error), "dropping removed members' acknowledgements");
        }
    }
}

fn is_member(spec: &EffectiveSpec, folder: &str, device: &Fingerprint) -> bool {
    spec.devices.contains_key(device)
        && spec
            .folders
            .get(folder)
            .is_some_and(|folder| folder.members.contains(device))
}
