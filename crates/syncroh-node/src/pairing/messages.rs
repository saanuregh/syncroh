// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `syncroh/pair/1` messages and their framing: a u32 big-endian length, then a postcard
//! [`PairMessage`] of at most [`MAX_PAIR_FRAME`] bytes, on the one bidirectional stream the
//! inviter opens. The order is fixed: the inviter's [`PairMessage::Offer`], the joiner's
//! [`PairMessage::Request`], then the inviter's [`PairMessage::Reply`] or
//! [`PairMessage::Refused`].

use iroh::EndpointAddr;
use iroh::endpoint::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use syncroh_core::crypto::{Fingerprint, PublicKey, Signature};
use syncroh_core::log::LogHash;

use crate::protocol::{FrameError, SMALL_FRAME, encode_frame_with, read_frame_with};

/// Every pairing message fits: the largest, a request or a reply, holds an ML-DSA-87 key or
/// signature (2592 and 4627 bytes) and a few small fields.
pub const MAX_PAIR_FRAME: usize = SMALL_FRAME;

/// The ML-DSA-87 signature domain of both pairing proofs.
pub const PAIR_SIGNATURE_DOMAIN: &str = "pair";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairMessage {
    Offer(PairOffer),
    Request(JoinRequest),
    Reply(JoinReply),
    Refused(JoinRefused),
}

/// The inviter's first frame: what the transcript needs before the joiner can prove anything.
/// Unauthenticated until the reply's MAC and signature over the transcript check out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairOffer {
    /// The inviter's ML-DSA-87 device key.
    pub inviter_public: PublicKey,
    /// The root the cluster's log verifies from now.
    pub root: Fingerprint,
    pub cluster_id: Fingerprint,
}

/// The joiner's proofs over `digest(Joiner)`: the invite MAC and its device key's signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The joiner's ML-DSA-87 device key, which the spec entry lists by fingerprint.
    pub joiner_public: PublicKey,
    /// The joiner's EndpointId; must be the one TLS authenticated.
    pub joiner_endpoint: [u8; 32],
    /// HMAC-SHA-384, 48 bytes.
    pub mac: Vec<u8>,
    pub signature: Signature,
}

/// The inviter's proofs over `digest(Inviter)` and what it did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinReply {
    /// The inviter's own endpoint, which the joiner dials to be enrolled.
    pub inviter_addr: EndpointAddr,
    pub outcome: JoinOutcome,
    /// HMAC-SHA-384, 48 bytes.
    pub mac: Vec<u8>,
    pub signature: Signature,
}

/// What the inviter did with the join.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinOutcome {
    /// The spec lists the joiner now.
    Added,
    /// The change waits for more admins' approvals (`approvals` above 1).
    Proposed { id: LogHash },
}

/// Why the inviter refused a join.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum JoinRefused {
    #[error("the inviter could not verify the proof; check the link or the words")]
    BadProof,
    #[error("the invite has expired or was used")]
    Expired,
    #[error("the cluster spec lists a device of that name or key already")]
    NameTaken,
    #[error("the inviting device is no longer an admin")]
    NotAdmin,
    #[error("the inviter could not change the cluster spec: {0}")]
    Spec(String),
}

pub async fn write_message(send: &mut SendStream, message: &PairMessage) -> Result<(), FrameError> {
    let frame = encode_frame_with(message, |_| MAX_PAIR_FRAME)?;
    send.write_all(&frame).await.map_err(FrameError::Write)
}

/// The next message, or `None` when the stream finished cleanly between frames.
pub async fn read_message(recv: &mut RecvStream) -> Result<Option<PairMessage>, FrameError> {
    read_frame_with(recv, |_| MAX_PAIR_FRAME).await
}
