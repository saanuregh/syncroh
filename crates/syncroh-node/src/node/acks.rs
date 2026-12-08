// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! This device's signed acknowledgements (M2 decision 3), and what the members of a folder
//! acknowledged.
//!
//! What the other members acknowledged goes to each folder's planner as `Event::Acks` when it
//! changed, and at least every [`ACK_EVERY`], so the planner compacts and prunes (M2 decisions
//! 2 to 5). A member silent past the spec's absence limit is marked absent there. The stored
//! acknowledgements are read again only after one from a peer changed them, or the spec
//! changed, and every [`ACK_EVERY`], when absence may have changed.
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
use syncroh_core::planner::{Event, MemberAck};
use tokio::time::Instant;
use tracing::warn;

use super::run::{Engine, now};
use super::{Node, NodeError};
use crate::store::StoredAck;
use crate::transport::blocking;

const ACK_EVERY: Duration = Duration::from_secs(10 * 60);
const ACK_HEARTBEAT: Duration = Duration::from_secs(24 * 60 * 60);
const DAY_S: u64 = 24 * 60 * 60;

/// The acknowledgements a folder's planner last got.
pub(super) struct AcksFed {
    acks: Vec<MemberAck>,
    at: Instant,
    /// Stored acknowledgements or the members changed since; read them again.
    stale: bool,
}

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
                &self.transport.cluster_id(),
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

impl Engine {
    /// Hands each running folder's planner what the folder's other current members
    /// acknowledged, when that changed, at least every [`ACK_EVERY`], and always when `synced`
    /// (a `sync_once` call is answered). Reads the store only for a folder never fed, marked
    /// by [`Engine::acks_changed`], due, or `synced`.
    pub(super) async fn feed_acks(&mut self, synced: bool) {
        if !self.enrolled {
            return;
        }
        let limit_s = u64::from(self.spec.absence_limit_days).saturating_mul(DAY_S);
        let now_s = now().as_secs();
        let running: Vec<String> = self
            .folders
            .iter()
            .filter(|(_, runtime)| {
                runtime.planner.is_some()
                    && (synced
                        || runtime
                            .acks_fed
                            .as_ref()
                            .is_none_or(|fed| fed.stale || fed.at.elapsed() >= ACK_EVERY))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in running {
            let (store, folder) = (self.store.clone(), id.clone());
            let stored = match blocking(move || store.folder_acks(&folder)).await {
                Ok(stored) => stored,
                Err(error) => {
                    warn!(folder = id, error = %crate::text::error_chain(&error), "reading acknowledgements");
                    continue;
                }
            };
            let members = self.spec.folders.get(&id).map(|folder| &folder.members);
            let acks: Vec<MemberAck> = stored
                .into_iter()
                .filter(|ack| {
                    ack.acker != self.me
                        && self.spec.devices.contains_key(&ack.acker)
                        && members.is_some_and(|members| members.contains(&ack.acker))
                })
                .map(|ack| MemberAck {
                    member: ack.acker,
                    absent: now_s.saturating_sub(ack.heard_s) > limit_s,
                    progress: ack.progress,
                })
                .collect();
            let Some(runtime) = self.folders.get_mut(&id) else {
                continue;
            };
            let due = synced
                || runtime
                    .acks_fed
                    .as_ref()
                    .is_none_or(|fed| fed.acks != acks || fed.at.elapsed() >= ACK_EVERY);
            if !due {
                if let Some(fed) = runtime.acks_fed.as_mut() {
                    fed.stale = false;
                }
                continue;
            }
            runtime.acks_fed = Some(AcksFed {
                acks: acks.clone(),
                at: Instant::now(),
                stale: false,
            });
            self.feed(&id, Event::Acks(acks)).await;
        }
    }
}

impl Engine {
    /// The stored acknowledgements of `folder`, or the members counted, changed: the next
    /// [`Engine::feed_acks`] reads them again.
    pub(super) fn acks_changed(&mut self, folder: &str) {
        if let Some(fed) = self
            .folders
            .get_mut(folder)
            .and_then(|runtime| runtime.acks_fed.as_mut())
        {
            fed.stale = true;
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
