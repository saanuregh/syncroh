// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The joiner's side of pairing (steps 2, 4 and 5 of the module docs in `pairing.rs`): dial the
//! inviter's temporary endpoint, prove the secret, check the inviter's proof, then pin the
//! cluster and start dialing the inviter to be enrolled.

use iroh::EndpointAddr;
use iroh::address_lookup::MemoryLookup;
use syncroh_core::crypto::{Fingerprint, verify};
use syncroh_core::invite::{InviteSecret, MacKey, PairRole, PairTranscript};
use tokio::time::Instant;

use super::link::invite_endpoint_key;
use super::messages::{
    JoinOutcome, JoinRequest, PAIR_SIGNATURE_DOMAIN, PairMessage, read_message, write_message,
};
use super::{CONFIRM_WITHIN, JoinResult, LinkError, PairingError};
use crate::config::{self, Config, ConfigError};
use crate::node::{Node, NodeError};
use crate::protocol::{PAIR_ALPN, PAIR_EXPORTER_LABEL};
use crate::transport::{
    ClusterIdentity, SETUP_TIMEOUT, SessionError, blocking, exporter_with, require_device_kx_group,
};

/// A proven pairing whose root the user has not confirmed yet (a words join).
pub(crate) struct Unconfirmed {
    paired: Paired,
    since: Instant,
}

/// What a pairing established; nothing is written yet.
#[derive(Clone)]
struct Paired {
    cluster: ClusterIdentity,
    inviter: Fingerprint,
    inviter_addr: EndpointAddr,
    outcome: JoinOutcome,
}

impl Node {
    /// `syncroh device join`: pairs with the invite whose secret this is. `root` is the link's
    /// root, which the inviter must offer; then the cluster is pinned at once. Without it
    /// (words), the result asks the user to confirm the offered root ([`Node::confirm_join`]).
    /// `addr` is the link's address of the inviter's temporary endpoint; without it, discovery
    /// must find that endpoint. Refused on a device that pins a root or holds a log, and for a
    /// managed config, before anything is sent.
    pub async fn join(
        &self,
        secret: InviteSecret,
        root: Option<Fingerprint>,
        addr: Option<EndpointAddr>,
    ) -> Result<JoinResult, NodeError> {
        let mut joining = self
            .pairing()
            .joining
            .try_lock()
            .map_err(|_| PairingError::JoinRunning)?;
        *joining = None;
        self.check_unjoined().await?;
        let id = invite_endpoint_key(&secret)
            .map_err(PairingError::Link)?
            .public();
        let addr = match addr {
            Some(addr) if addr.id != id => {
                return Err(PairingError::Link(LinkError::WrongAddress).into());
            }
            Some(addr) => addr,
            None => EndpointAddr::new(id),
        };
        let mac_key = secret.mac_key().map_err(PairingError::Crypto)?;
        drop(secret);
        let paired = tokio::time::timeout(SETUP_TIMEOUT, self.pair(addr, &mac_key, root))
            .await
            .map_err(|elapsed| PairingError::Unreachable(SessionError::Timeout(elapsed)))??;
        if root.is_some() {
            return self.finish_join(paired).await;
        }
        let result = JoinResult::ConfirmRoot {
            root: paired.cluster.root,
            cluster_id: paired.cluster.id,
            inviter: paired.inviter,
        };
        *joining = Some(Unconfirmed {
            paired,
            since: Instant::now(),
        });
        Ok(result)
    }

    /// Confirms the root a words join showed, within [`CONFIRM_WITHIN`], and pins the cluster.
    /// A wrong root writes nothing and leaves the join waiting, so a typo can be corrected.
    pub async fn confirm_join(&self, root: Fingerprint) -> Result<JoinResult, NodeError> {
        let mut joining = self
            .pairing()
            .joining
            .try_lock()
            .map_err(|_| PairingError::JoinRunning)?;
        let Some(unconfirmed) = joining.as_ref() else {
            return Err(PairingError::NothingToConfirm.into());
        };
        if unconfirmed.since.elapsed() > CONFIRM_WITHIN {
            *joining = None;
            return Err(PairingError::ConfirmExpired.into());
        }
        if unconfirmed.paired.cluster.root != root {
            return Err(PairingError::RootNotConfirmed.into());
        }
        self.check_unjoined().await?;
        let unconfirmed = joining.take().expect("checked above");
        self.finish_join(unconfirmed.paired).await
    }

    /// Refuses a device that pins a root or holds a log, or whose config cannot be edited.
    async fn check_unjoined(&self) -> Result<(), NodeError> {
        if self.transport().cluster().is_some() || self.transport().is_enrolled() {
            return Err(PairingError::AlreadyInCluster.into());
        }
        let file = self.config_file().clone();
        let config = blocking(move || -> Result<Config, ConfigError> {
            let path = file.path();
            if config::is_managed(path)? {
                let path = path.to_owned();
                return Err(ConfigError::Managed { path });
            }
            file.load()
        })
        .await?;
        if config.cluster_root.is_some() {
            return Err(PairingError::AlreadyInCluster.into());
        }
        Ok(())
    }

    /// Dials the temporary endpoint and runs the joiner's side of the exchange.
    async fn pair(
        &self,
        addr: EndpointAddr,
        mac_key: &MacKey,
        expected_root: Option<Fingerprint>,
    ) -> Result<Paired, PairingError> {
        let conn = self
            .endpoint()
            .connect(addr, PAIR_ALPN)
            .await
            .map_err(|error| PairingError::Unreachable(SessionError::Connect(error)))?;
        require_device_kx_group(&conn).map_err(SessionError::from)?;
        let exporter = exporter_with(&conn, PAIR_EXPORTER_LABEL)?;
        let (mut send, mut recv) = conn.accept_bi().await.map_err(SessionError::from)?;
        let Some(PairMessage::Offer(offer)) =
            read_message(&mut recv).await.map_err(SessionError::from)?
        else {
            return Err(SessionError::Unexpected("expected the inviter's offer").into());
        };
        if let Some(expected) = expected_root
            && expected != offer.root
        {
            conn.close(0u32.into(), b"root mismatch");
            return Err(PairingError::RootMismatch {
                expected,
                offered: offer.root,
            });
        }
        let joiner_endpoint = *self.endpoint_id().as_bytes();
        let transcript = PairTranscript {
            exporter,
            joiner: self.device(),
            joiner_endpoint,
            inviter: offer.inviter_public.fingerprint(),
            root: offer.root,
            cluster_id: offer.cluster_id,
        };
        let digest = transcript.digest(PairRole::Joiner);
        let request = JoinRequest {
            joiner_public: self.signing_key().public(),
            joiner_endpoint,
            mac: mac_key.sign(&digest).to_vec(),
            signature: self
                .signing_key()
                .sign(PAIR_SIGNATURE_DOMAIN, &digest)
                .map_err(SessionError::Sign)?,
        };
        write_message(&mut send, &PairMessage::Request(request))
            .await
            .map_err(SessionError::from)?;
        let reply = match read_message(&mut recv).await.map_err(SessionError::from)? {
            Some(PairMessage::Reply(reply)) => reply,
            Some(PairMessage::Refused(refusal)) => return Err(PairingError::Refused(refusal)),
            _ => return Err(SessionError::Unexpected("expected the inviter's reply").into()),
        };
        conn.close(0u32.into(), b"paired");
        let answer = transcript.digest(PairRole::Inviter);
        let proven = mac_key.verify(&answer, &reply.mac)
            && verify(
                &offer.inviter_public,
                PAIR_SIGNATURE_DOMAIN,
                &answer,
                &reply.signature,
            )
            .is_ok();
        if !proven {
            return Err(PairingError::BadInviterProof);
        }
        Ok(Paired {
            cluster: ClusterIdentity {
                root: offer.root,
                id: offer.cluster_id,
            },
            inviter: transcript.inviter,
            inviter_addr: reply.inviter_addr,
            outcome: reply.outcome,
        })
    }

    /// Pins the cluster in `syncroh.toml` and in the transport, then has the event loop dial
    /// the inviter to be enrolled.
    async fn finish_join(&self, paired: Paired) -> Result<JoinResult, NodeError> {
        let Paired {
            cluster,
            inviter_addr,
            outcome,
            ..
        } = paired;
        {
            let _editing = self.lock_config().await;
            let (file, addr) = (self.config_file().clone(), inviter_addr.clone());
            blocking(move || {
                config::prepare_joined_cluster(&file, &cluster.root, &cluster.id, &addr)?.commit()
            })
            .await?;
        }
        self.transport().set_cluster(cluster)?;
        if let Ok(lookup) = self.endpoint().address_lookup() {
            lookup.add(MemoryLookup::from_endpoint_info([inviter_addr.clone()]));
        }
        self.joined(cluster, inviter_addr);
        Ok(JoinResult::Joined {
            root: cluster.root,
            outcome,
        })
    }
}
