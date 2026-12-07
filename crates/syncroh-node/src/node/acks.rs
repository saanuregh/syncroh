// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! This device's signed acknowledgements (M2 decision 3), and what the members of a folder
//! acknowledged.
//!
//! Right after each save, a folder whose committed progress changed sends a new
//! acknowledgement, at most every [`ACK_EVERY`]; the first after the folder starts goes at
//! once, as does a changed one when a `sync_once` call is answered or after an index reset.
//! An unchanged one is sent again every [`ACK_HEARTBEAT`], so peers keep hearing a member that
//! has nothing new. Only saved state is acknowledged, so a crash never takes back what an
//! acknowledgement stated.

use std::time::Duration;

use syncroh_core::ack::{AckedProgress, SignedAck};
use syncroh_core::crypto::Fingerprint;
use tokio::time::Instant;
use tracing::warn;

use super::run::{Engine, now};
use super::{Node, NodeError};
use crate::store::StoredAck;
use crate::transport::blocking;

const ACK_EVERY: Duration = Duration::from_secs(10 * 60);
const ACK_HEARTBEAT: Duration = Duration::from_secs(24 * 60 * 60);

/// The acknowledgement a folder last sent.
pub(super) struct AckSent {
    epoch: u64,
    progress: Vec<(Fingerprint, u64, u64)>,
    at: Instant,
}

impl Engine {
    /// Signs and sends each saved folder's acknowledgement that is due; `synced` when a
    /// `sync_once` call is answered.
    pub(super) async fn send_acks(&mut self, synced: bool) {
        if !self.enrolled {
            return;
        }
        let mut due_acks = Vec::new();
        for (id, runtime) in &mut self.folders {
            let member = self
                .spec
                .folders
                .get(id)
                .is_some_and(|folder| folder.members.contains(&self.me));
            let Some(planner) = runtime
                .planner
                .as_ref()
                .filter(|_| member && !runtime.dirty)
            else {
                continue;
            };
            let (epoch, progress) = (planner.epoch(), planner.committed_progress());
            let due = runtime.ack_sent.as_ref().is_none_or(|sent| {
                let elapsed = sent.at.elapsed();
                let new_epoch = sent.epoch != epoch;
                let changed = new_epoch || sent.progress != progress;
                (changed && (synced || new_epoch || elapsed >= ACK_EVERY))
                    || elapsed >= ACK_HEARTBEAT
            });
            if !due {
                continue;
            }
            let entries = progress
                .iter()
                .map(|&(author, epoch, next_seq)| AckedProgress {
                    author,
                    epoch,
                    next_seq,
                })
                .collect();
            let signed = SignedAck::sign(
                &self.key,
                &self.cluster_id,
                id.clone(),
                epoch,
                now().as_secs(),
                entries,
            );
            let ack = match signed {
                Ok(ack) => ack,
                Err(error) => {
                    warn!(folder = id, error = %crate::text::error_chain(&error), "signing an acknowledgement");
                    continue;
                }
            };
            runtime.ack_sent = Some(AckSent {
                epoch,
                progress,
                at: Instant::now(),
            });
            due_acks.push(ack);
        }
        // Awaited, not spawned, so a stopped node holds the store no longer.
        for ack in due_acks {
            if let Err(error) = self.transport.publish_ack(ack).await {
                warn!(error = %crate::text::error_chain(&error), "sending an acknowledgement");
            }
        }
    }
}

impl Node {
    /// What each current member of `folder` acknowledged and when it was last heard, this
    /// device included once it sent one; members never heard are missing.
    pub async fn folder_acks(&self, folder: &str) -> Result<Vec<StoredAck>, NodeError> {
        let spec = self.transport.spec();
        let (store, id) = (self.store.clone(), folder.to_owned());
        let stored = blocking(move || store.folder_acks(&id)).await?;
        let members = spec.folders.get(folder).map(|folder| &folder.members);
        Ok(stored
            .into_iter()
            .filter(|ack| {
                spec.devices.contains_key(&ack.acker)
                    && members.is_some_and(|members| members.contains(&ack.acker))
            })
            .collect())
    }
}
