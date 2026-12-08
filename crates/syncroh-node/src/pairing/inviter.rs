// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The inviter's side of pairing: the temporary endpoint, its accept loop, and the checks and
//! spec change for one joiner (steps 1, 3 and 4 of the module docs in `pairing.rs`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use iroh::endpoint::{Connection, Endpoint, Incoming, SendStream};
use syncroh_core::crypto::{Fingerprint, verify};
use syncroh_core::invite::{InviteSecret, MacKey, PairRole, PairTranscript};
use syncroh_core::spec::{ClusterSpec, DeviceEntry};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::link::{InviteLink, invite_endpoint_key};
use super::messages::{
    JoinOutcome, JoinRefused, JoinReply, PAIR_SIGNATURE_DOMAIN, PairMessage, PairOffer,
    read_message, write_message,
};
use super::{Invite, Invites, MAX_OPEN_INVITES, OpenInvite, PairingError, lock};
use crate::node::{ApplyOutcome, Node, NodeError};
use crate::protocol::PAIR_EXPORTER_LABEL;
use crate::transport::{
    NetworkConfig, Relays, SETUP_TIMEOUT, SessionError, bind_pair_endpoint, exporter_with,
    require_device_kx_group,
};

/// Pairing connections one invite serves at once; more are refused until one ends.
const MAX_PAIR_CONNECTIONS: usize = 4;
/// After a failed proof, the next is checked only this much later (decision 13).
const FAILED_PROOF_PAUSE: Duration = Duration::from_secs(1);
/// How long the link waits for a home relay, so it carries the relay URL when relays are on.
const RELAY_WAIT: Duration = Duration::from_secs(10);
/// How long the inviter waits for the joiner to read the reply before closing.
const REPLY_LINGER: Duration = Duration::from_secs(5);

/// What one open invite grants, shared by its connections.
struct Grant {
    name: String,
    folders: Vec<String>,
    mac_key: MacKey,
    expires: Instant,
    /// When the last proof failed, for the one-per-second limit.
    last_failure: Option<Instant>,
    used: bool,
}

impl Node {
    /// `syncroh device invite`: checks that this device is an admin, that `name` is free and
    /// that each folder is in the spec or on this device, then opens an invite on a temporary
    /// endpoint (see `pairing.rs`). Holds a weak handle only, so an open invite never keeps
    /// the node from stopping.
    pub async fn create_invite(
        self: &Arc<Self>,
        name: &str,
        folders: &[String],
    ) -> Result<Invite, NodeError> {
        let spec = self
            .invited_spec(name, folders, Fingerprint::from_bytes([0; 48]), [0; 32])
            .await?;
        spec.validate()
            .map_err(|error| PairingError::Spec(error.to_string()))?;
        let pairing = self.pairing();
        if lock(&pairing.invites).open.len() >= MAX_OPEN_INVITES {
            return Err(PairingError::TooManyInvites.into());
        }
        let secret = InviteSecret::generate().map_err(PairingError::Crypto)?;
        let mac_key = secret.mac_key().map_err(PairingError::Crypto)?;
        let network = NetworkConfig {
            secret_key: invite_endpoint_key(&secret).map_err(PairingError::Link)?,
            relays: self.network().relays.clone(),
            local_discovery: self.network().local_discovery,
            port: 0,
            addresses: Vec::new(),
        };
        let endpoint = bind_pair_endpoint(network)
            .await
            .map_err(PairingError::Bind)?;
        if self.network().relays != Relays::Disabled {
            let _ = tokio::time::timeout(RELAY_WAIT, endpoint.online()).await;
        }
        let link = InviteLink {
            secret,
            root: self.pinned_root(),
            addr: endpoint.addr(),
        };
        let invite = Invite {
            link: link.to_link().map_err(PairingError::Link)?,
            words: link.secret.to_words(),
            expires_at: SystemTime::now() + pairing.lifetime,
        };
        drop(link);
        let grant = Grant {
            name: name.to_owned(),
            folders: folders.to_vec(),
            mac_key,
            expires: Instant::now() + pairing.lifetime,
            last_failure: None,
            used: false,
        };
        // Checked again: another invite may have opened while this one bound its endpoint.
        let refused = {
            let mut invites = lock(&pairing.invites);
            if invites.open.len() >= MAX_OPEN_INVITES {
                true
            } else {
                let id = invites.next;
                invites.next += 1;
                let task = tokio::spawn(serve_invite(
                    Arc::downgrade(self),
                    endpoint.clone(),
                    grant,
                    Arc::downgrade(&pairing.invites),
                    id,
                ));
                invites.open.insert(
                    id,
                    OpenInvite {
                        endpoint: endpoint.clone(),
                        task,
                    },
                );
                false
            }
        };
        if refused {
            endpoint.close().await;
            return Err(PairingError::TooManyInvites.into());
        }
        info!(
            device = name,
            folders = ?folders,
            minutes = pairing.lifetime.as_secs() / 60,
            "invite opened"
        );
        Ok(invite)
    }

    /// The head's spec with the invited device added and in each folder, checked as far as
    /// a pairing can be: this device is an admin, the name and key are free, each folder is in
    /// the spec or on this device. With `approvals` above 1, applying it proposes it.
    async fn invited_spec(
        &self,
        name: &str,
        folders: &[String],
        fingerprint: Fingerprint,
        endpoint_id: [u8; 32],
    ) -> Result<ClusterSpec, PairingError> {
        let effective = self.transport().spec();
        if !self.transport().is_enrolled() || !effective.admins.contains(&self.device()) {
            return Err(PairingError::NotAdmin);
        }
        let mut spec = self
            .log()
            .await
            .map_err(|error| PairingError::Spec(crate::text::error_chain(&error)))?
            .head_spec();
        if spec.device(name).is_some() {
            return Err(PairingError::NameTaken(name.to_owned()));
        }
        if spec
            .devices
            .iter()
            .any(|device| device.fingerprint == fingerprint || device.endpoint_id == endpoint_id)
        {
            return Err(PairingError::Spec(
                "the cluster spec lists this device already".to_owned(),
            ));
        }
        let held = self
            .status()
            .await
            .map_err(|error| PairingError::Spec(crate::text::error_chain(&error)))?
            .folders;
        let own_name = spec
            .devices
            .iter()
            .find(|device| device.fingerprint == self.device())
            .map(|device| device.name.clone());
        spec.devices.push(DeviceEntry {
            name: name.to_owned(),
            fingerprint,
            endpoint_id,
            groups: Vec::new(),
        });
        let invited = [name.to_owned()];
        for id in folders {
            let in_spec = spec.folders.iter().any(|folder| folder.id == *id);
            let holder = own_name
                .clone()
                .filter(|_| held.iter().any(|folder| folder.id == *id));
            if !in_spec && holder.is_none() {
                return Err(PairingError::NoFolder(id.clone()));
            }
            crate::spec_rules::share_folder(&mut spec, id, &invited, holder);
        }
        Ok(spec)
    }

    /// Applies (or proposes) the spec that adds a proven joiner.
    async fn add_invited(
        &self,
        grant: &Grant,
        fingerprint: Fingerprint,
        endpoint_id: [u8; 32],
    ) -> Result<JoinOutcome, JoinRefused> {
        let spec = self
            .invited_spec(&grant.name, &grant.folders, fingerprint, endpoint_id)
            .await
            .map_err(|error| match error {
                PairingError::NotAdmin => JoinRefused::NotAdmin,
                PairingError::NameTaken(_) => JoinRefused::NameTaken,
                other => JoinRefused::Spec(other.to_string()),
            })?;
        match self.apply_or_propose(spec).await {
            Ok(ApplyOutcome::Applied(_)) => Ok(JoinOutcome::Added),
            Ok(ApplyOutcome::Proposed(proposal, _)) => Ok(JoinOutcome::Proposed {
                id: proposal
                    .id()
                    .map_err(|error| JoinRefused::Spec(error.to_string()))?,
            }),
            Err(error) => Err(JoinRefused::Spec(crate::text::error_chain(&error))),
        }
    }
}

/// Accepts pairing connections until the invite is used or expires, then closes its endpoint
/// and forgets it.
async fn serve_invite(
    node: Weak<Node>,
    endpoint: Endpoint,
    grant: Grant,
    invites: Weak<std::sync::Mutex<Invites>>,
    id: u64,
) {
    let (expires, name) = (grant.expires, grant.name.clone());
    let grant = Arc::new(AsyncMutex::new(grant));
    let spent = Arc::new(AtomicBool::new(false));
    let slots = Arc::new(Semaphore::new(MAX_PAIR_CONNECTIONS));
    let mut connections = JoinSet::new();
    let used = loop {
        tokio::select! {
            () = tokio::time::sleep_until(expires) => break false,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break false };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let (node, grant, spent) = (node.clone(), grant.clone(), spent.clone());
                connections.spawn(async move {
                    let _slot = slot;
                    let served = serve_joiner(node, grant, spent, incoming);
                    match tokio::time::timeout(SETUP_TIMEOUT, served).await {
                        Ok(Err(error)) => debug!(
                            error = %crate::text::error_chain(&error),
                            "pairing connection failed"
                        ),
                        Err(_) => debug!("pairing connection timed out"),
                        Ok(Ok(())) => {}
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {
                if spent.load(Ordering::Acquire) {
                    break true;
                }
            }
        }
    };
    connections.shutdown().await;
    endpoint.close().await;
    if !used {
        info!(device = name, "invite expired unused");
    }
    if let Some(invites) = invites.upgrade() {
        lock(&invites).open.remove(&id);
    }
}

/// One pairing connection; sets `spent` when it used the invite up.
async fn serve_joiner(
    node: Weak<Node>,
    grant: Arc<AsyncMutex<Grant>>,
    spent: Arc<AtomicBool>,
    incoming: Incoming,
) -> Result<(), SessionError> {
    let conn = incoming
        .accept()
        .map_err(SessionError::Connection)?
        .await
        .map_err(SessionError::Accept)?;
    require_device_kx_group(&conn)?;
    let joiner_id = conn.remote_id();
    let (offer, me) = {
        let Some(node) = node.upgrade() else {
            return Ok(());
        };
        let Some(cluster) = node.transport().cluster() else {
            return Ok(());
        };
        let offer = PairOffer {
            inviter_public: node.signing_key().public(),
            root: cluster.root,
            cluster_id: cluster.id,
        };
        (offer, node.device())
    };
    let exporter = exporter_with(&conn, PAIR_EXPORTER_LABEL)?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_message(&mut send, &PairMessage::Offer(offer.clone())).await?;
    let Some(PairMessage::Request(request)) = read_message(&mut recv).await? else {
        return Err(SessionError::Unexpected("expected a join request"));
    };

    let mut grant = grant.lock().await;
    if let Some(failed) = grant.last_failure {
        tokio::time::sleep_until(failed + FAILED_PROOF_PAUSE).await;
    }
    if grant.used || Instant::now() >= grant.expires {
        write_message(&mut send, &PairMessage::Refused(JoinRefused::Expired)).await?;
        return finish(&conn, send).await;
    }
    let joiner = request.joiner_public.fingerprint();
    let transcript = PairTranscript {
        exporter,
        joiner,
        joiner_endpoint: request.joiner_endpoint,
        inviter: me,
        root: offer.root,
        cluster_id: offer.cluster_id,
    };
    let digest = transcript.digest(PairRole::Joiner);
    let proven = request.joiner_endpoint == *joiner_id.as_bytes()
        && grant.mac_key.verify(&digest, &request.mac)
        && verify(
            &request.joiner_public,
            PAIR_SIGNATURE_DOMAIN,
            &digest,
            &request.signature,
        )
        .is_ok();
    if !proven {
        grant.last_failure = Some(Instant::now());
        warn!(
            device = grant.name,
            joiner_endpoint = %joiner_id,
            "a join attempt failed its proof; the invite stays open"
        );
        write_message(&mut send, &PairMessage::Refused(JoinRefused::BadProof)).await?;
        return finish(&conn, send).await;
    }

    let Some(node) = node.upgrade() else {
        return Ok(());
    };
    let outcome = match node
        .add_invited(&grant, joiner, request.joiner_endpoint)
        .await
    {
        Ok(outcome) => outcome,
        Err(refusal) => {
            warn!(device = grant.name, %refusal, "refused a proven join; the invite stays open");
            write_message(&mut send, &PairMessage::Refused(refusal)).await?;
            return finish(&conn, send).await;
        }
    };
    grant.used = true;
    spent.store(true, Ordering::Release);
    let answer = transcript.digest(PairRole::Inviter);
    let reply = JoinReply {
        inviter_addr: node.endpoint().addr(),
        outcome,
        mac: grant.mac_key.sign(&answer).to_vec(),
        signature: node
            .signing_key()
            .sign(PAIR_SIGNATURE_DOMAIN, &answer)
            .map_err(SessionError::Sign)?,
    };
    drop(node);
    match outcome {
        JoinOutcome::Added => info!(device = grant.name, %joiner, "invite used: device added"),
        JoinOutcome::Proposed { id } => info!(
            device = grant.name,
            %joiner,
            proposal = %id,
            "invite used: adding the device waits for more approvals"
        ),
    }
    write_message(&mut send, &PairMessage::Reply(reply)).await?;
    finish(&conn, send).await
}

/// Ends the stream and waits briefly for the joiner to close, so the last frame arrives
/// before the endpoint closes.
async fn finish(conn: &Connection, mut send: SendStream) -> Result<(), SessionError> {
    let _ = send.finish();
    let _ = tokio::time::timeout(REPLY_LINGER, conn.closed()).await;
    Ok(())
}
