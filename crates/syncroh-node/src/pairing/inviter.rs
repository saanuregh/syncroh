// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The inviter's side of pairing: the temporary endpoint, its accept loop, and the checks and
//! spec change for one joiner (steps 1, 3 and 4 of the module docs in `pairing.rs`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use iroh::endpoint::{Connection, Endpoint, Incoming, SendStream};
use syncroh_core::crypto::{Fingerprint, verify};
use syncroh_core::invite::{InviteSecret, MacKey, PairRole, PairTranscript};
use syncroh_core::spec::{ClusterSpec, DeviceEntry};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::link::{InviteLink, invite_endpoint_key};
use super::messages::{
    JoinOutcome, JoinRefused, JoinReply, PAIR_SIGNATURE_DOMAIN, PairMessage, PairOffer,
    read_message, write_message,
};
use super::{Invite, Invites, MAX_OPEN_INVITES, OpenInvite, PairingError};
use crate::node::{ApplyOutcome, Node, NodeError};
use crate::protocol::PAIR_EXPORTER_LABEL;
use crate::sync_util::lock;
use crate::transport::{
    NetworkConfig, Relays, SETUP_TIMEOUT, SessionError, bind_pair_endpoint, exporter_with,
    require_device_kx_group,
};

/// Pairing connections one invite serves at once; a newer one drops the oldest still waiting
/// for its request, and is refused when every one has sent it.
const MAX_PAIR_CONNECTIONS: usize = 4;
/// How long a connection may take to send its join request after the offer.
const FIRST_REQUEST_WITHIN: Duration = Duration::from_secs(5);
/// How long sending the answer to a proven joiner may take, the linger included.
const REPLY_WITHIN: Duration = Duration::from_secs(10);
/// After a failed proof, the next is checked only this much later (decision 13).
const FAILED_PROOF_PAUSE: Duration = Duration::from_secs(1);
/// How long the link waits for a home relay, so it carries the relay URL when relays are on.
const RELAY_WAIT: Duration = Duration::from_secs(10);
/// How long the inviter waits for the joiner to read the reply before closing.
const REPLY_LINGER: Duration = Duration::from_secs(5);

/// Connections still waiting for their join request, oldest first, by connection number.
type Waiting = Arc<std::sync::Mutex<VecDeque<(u64, AbortHandle)>>>;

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
        let root = self.head_root();
        let link = InviteLink {
            secret,
            root,
            addr: endpoint.addr(),
        };
        let invite = Invite {
            link: link.to_link().map_err(PairingError::Link)?,
            words: link.secret.to_words(),
            root,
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

    /// Waits `delay` between adding a proven joiner to the spec and replying to it, so tests
    /// can end things while a reply is on its way.
    #[doc(hidden)]
    pub fn delay_pairing_replies(&self, delay: Duration) {
        let millis = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.pairing()
            .reply_delay_ms
            .store(millis, Ordering::Relaxed);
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
/// and forgets it. Connections still before their proof are stopped then; one whose proof was
/// accepted first gets its reply out (see [`answer_joiner`]).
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
    let waiting = Waiting::default();
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut next_connection = 0u64;
    let used = loop {
        tokio::select! {
            () = tokio::time::sleep_until(expires) => break false,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break false };
                let Some(slot) = free_slot(&slots, &waiting).await else {
                    incoming.refuse();
                    continue;
                };
                let connection = next_connection;
                next_connection += 1;
                let joiner = Joiner {
                    node: node.clone(),
                    grant: grant.clone(),
                    spent: spent.clone(),
                    waiting: waiting.clone(),
                    connection,
                };
                let stopped = stopped.clone();
                // Listed before the task can run, so it always finds itself until dropped.
                let mut entries = lock(&waiting);
                let task = connections.spawn(async move {
                    let _slot = slot;
                    serve_joiner(joiner, incoming, stopped).await;
                });
                entries.push_back((connection, task));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {
                if spent.load(Ordering::Acquire) {
                    break true;
                }
            }
        }
    };
    let _ = stop.send(true);
    while connections.join_next().await.is_some() {}
    endpoint.close().await;
    // A joiner proven just before the invite expired may have used it meanwhile.
    if !used && !spent.load(Ordering::Acquire) {
        info!(device = name, "invite expired unused");
    }
    if let Some(invites) = invites.upgrade() {
        lock(&invites).open.remove(&id);
    }
}

/// A slot for a new connection. When all are taken, the oldest connection still waiting for
/// its request is dropped to make room; `None` when every connection has sent one.
async fn free_slot(slots: &Arc<Semaphore>, waiting: &Waiting) -> Option<OwnedSemaphorePermit> {
    if let Ok(slot) = slots.clone().try_acquire_owned() {
        return Some(slot);
    }
    let (_, oldest) = lock(waiting).pop_front()?;
    oldest.abort();
    debug!("dropped the oldest pairing connection waiting for its request to make room");
    // The dropped connection gives its slot back as its task ends.
    slots.clone().acquire_owned().await.ok()
}

/// What one pairing connection shares with its invite.
struct Joiner {
    node: Weak<Node>,
    grant: Arc<AsyncMutex<Grant>>,
    /// Set once the invite is used up.
    spent: Arc<AtomicBool>,
    waiting: Waiting,
    /// This connection's number in `waiting`.
    connection: u64,
}

/// A connection's entry in [`Waiting`], taken out however the connection ends.
struct Listed {
    waiting: Waiting,
    connection: u64,
}

impl Listed {
    /// Takes the entry out; false if [`free_slot`] took it already.
    fn leave(&self) -> bool {
        let mut waiting = lock(&self.waiting);
        let index = waiting
            .iter()
            .position(|(connection, _)| *connection == self.connection);
        index.map(|index| waiting.remove(index)).is_some()
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.leave();
    }
}

/// A joiner whose proofs verified, with the invite held for it.
struct Proven {
    conn: Connection,
    send: SendStream,
    grant: OwnedMutexGuard<Grant>,
    transcript: PairTranscript,
}

/// One pairing connection. Until its proof is accepted, it ends when the invite stops
/// (`stopped`) or after [`SETUP_TIMEOUT`]; after that, it answers on its own clock.
async fn serve_joiner(joiner: Joiner, incoming: Incoming, mut stopped: watch::Receiver<bool>) {
    let node = joiner.node.clone();
    let spent = joiner.spent.clone();
    let checked = tokio::select! {
        _ = stopped.wait_for(|stopped| *stopped) => return,
        checked = tokio::time::timeout(SETUP_TIMEOUT, check_joiner(joiner, incoming)) => checked,
    };
    let proven = match checked {
        Ok(Ok(Some(proven))) => proven,
        Ok(Ok(None)) => return,
        Ok(Err(error)) => {
            debug!(error = %crate::text::error_chain(&error), "pairing connection failed");
            return;
        }
        Err(_) => {
            debug!("pairing connection timed out");
            return;
        }
    };
    if let Err(error) = answer_joiner(node, spent, proven).await {
        debug!(error = %crate::text::error_chain(&error), "sending the pairing reply failed");
    }
}

/// Offers the invite, reads the joiner's request and checks its proofs. `None` when the
/// joiner was refused (and told so) or the node is gone.
async fn check_joiner(joiner: Joiner, incoming: Incoming) -> Result<Option<Proven>, SessionError> {
    let listed = Listed {
        waiting: joiner.waiting.clone(),
        connection: joiner.connection,
    };
    let conn = incoming
        .accept()
        .map_err(SessionError::Connection)?
        .await
        .map_err(SessionError::Accept)?;
    require_device_kx_group(&conn)?;
    let joiner_id = conn.remote_id();
    let (offer, me) = {
        let Some(node) = joiner.node.upgrade() else {
            return Ok(None);
        };
        let Some(cluster) = node.transport().cluster() else {
            return Ok(None);
        };
        let offer = PairOffer {
            inviter_public: node.signing_key().public(),
            root: node.head_root(),
            cluster_id: cluster.id,
        };
        (offer, node.device())
    };
    let exporter = exporter_with(&conn, PAIR_EXPORTER_LABEL)?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_message(&mut send, &PairMessage::Offer(offer.clone())).await?;
    let request = tokio::time::timeout(FIRST_REQUEST_WITHIN, read_message(&mut recv))
        .await
        .map_err(SessionError::Timeout)??;
    let Some(PairMessage::Request(request)) = request else {
        return Err(SessionError::Unexpected("expected a join request"));
    };
    if !listed.leave() {
        // Dropped to make room for a newer connection just as the request came.
        return Ok(None);
    }

    let mut grant = joiner.grant.lock_owned().await;
    if let Some(failed) = grant.last_failure {
        tokio::time::sleep_until(failed + FAILED_PROOF_PAUSE).await;
    }
    if grant.used || Instant::now() >= grant.expires {
        write_message(&mut send, &PairMessage::Refused(JoinRefused::Expired)).await?;
        finish(&conn, send).await;
        return Ok(None);
    }
    let transcript = PairTranscript {
        exporter,
        joiner: request.joiner_public.fingerprint(),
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
        finish(&conn, send).await;
        return Ok(None);
    }
    Ok(Some(Proven {
        conn,
        send,
        grant,
        transcript,
    }))
}

/// Adds a proven joiner to the spec (or refuses it) and sends the answer. Nothing but the
/// node stopping cuts this short, so a joiner the spec lists always hears so; only sending
/// is bounded, by [`REPLY_WITHIN`].
async fn answer_joiner(
    node: Weak<Node>,
    spent: Arc<AtomicBool>,
    proven: Proven,
) -> Result<(), SessionError> {
    let Proven {
        conn,
        send,
        mut grant,
        transcript,
    } = proven;
    let Some(node) = node.upgrade() else {
        return Ok(());
    };
    let joiner = transcript.joiner;
    let outcome = match node
        .add_invited(&grant, joiner, transcript.joiner_endpoint)
        .await
    {
        Ok(outcome) => outcome,
        Err(refusal) => {
            warn!(device = grant.name, %refusal, "refused a proven join; the invite stays open");
            drop(node);
            return send_within(&conn, send, PairMessage::Refused(refusal)).await;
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
    let delay = Duration::from_millis(node.pairing().reply_delay_ms.load(Ordering::Relaxed));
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
    drop(grant);
    tokio::time::sleep(delay).await;
    send_within(&conn, send, PairMessage::Reply(reply)).await
}

/// Sends the last message within [`REPLY_WITHIN`], then [`finish`]es.
async fn send_within(
    conn: &Connection,
    mut send: SendStream,
    message: PairMessage,
) -> Result<(), SessionError> {
    let sent = async {
        write_message(&mut send, &message).await?;
        finish(conn, send).await;
        Ok(())
    };
    tokio::time::timeout(REPLY_WITHIN, sent)
        .await
        .map_err(SessionError::Timeout)?
}

/// Ends the stream and waits briefly for the joiner to close, so the last frame arrives
/// before the endpoint closes.
async fn finish(conn: &Connection, mut send: SendStream) {
    let _ = send.finish();
    let _ = tokio::time::timeout(REPLY_LINGER, conn.closed()).await;
}
