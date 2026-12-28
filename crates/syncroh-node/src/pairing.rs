// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pairing (M3 decisions 10-14): an admin invites a device by name, and the new device joins
//! with the invite link or its 12 words, then enrolls through the usual path (`transport::
//! enroll`). The device protocol's hello (`protocol::hello`) is not involved.
//!
//! 1. The inviter ([`crate::Node::create_invite`], `inviter.rs`) makes an [`InviteSecret`] and
//!    starts a temporary endpoint whose key derives from it (`invite-address`), with the
//!    device's relay and discovery settings and ALPN `syncroh/pair/1` only. The invite lives
//!    [`INVITE_LIFETIME`] in memory, at most [`MAX_OPEN_INVITES`] at once, and is used up by
//!    one successful pairing.
//! 2. The joiner ([`crate::Node::join`], `joiner.rs`), in no cluster yet, derives that
//!    endpoint's id from the secret and dials it from its own endpoint. The inviter opens the
//!    one stream and sends its [`messages::PairOffer`] (its device key, the root and the
//!    cluster ID). A joiner with a link refuses a root other than the link's.
//! 3. The joiner sends its proofs over the pairing transcript (`syncroh_core::invite`): an
//!    HMAC keyed from the secret (`invite-mac`) and its device key's signature. The inviter
//!    checks both, one attempt per second per invite; a failed one is logged and refused, and
//!    the invite stays open. It then adds the `[[device]]` entry and the folder memberships to
//!    the spec, or proposes that change when `approvals` is above 1.
//! 4. The inviter answers with its own proofs and its device's address. The joiner checks
//!    them, then pins the root and the inviter's address in `syncroh.toml` and starts dialing
//!    the inviter to enroll. Without a link (words only) it first waits up to
//!    [`CONFIRM_WITHIN`] for the user to confirm the root ([`crate::Node::confirm_join`]).
//!
//! The secret, the words, the link and the MACs are never stored or logged.

mod inviter;
mod joiner;
mod link;
pub mod messages;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use iroh::EndpointAddr;
use iroh::endpoint::Endpoint;
use syncroh_core::crypto::{CryptoError, Fingerprint};
use syncroh_core::invite::{INVITE_WORD_COUNT, InviteSecret};
use tokio::task::JoinHandle;

use crate::sync_util::lock;
use crate::transport::{BindEndpointError, SessionError};

pub use link::{InviteLink, LinkError, MAX_LINK_LEN};
pub use messages::{JoinOutcome, JoinRefused};

/// How long an invite stays open (decision 13).
pub const INVITE_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Invites one device keeps open at once.
pub const MAX_OPEN_INVITES: usize = 4;
/// How long a words join waits for the user to confirm the root.
pub const CONFIRM_WITHIN: Duration = Duration::from_secs(2 * 60);

/// An open invite, for the admin to hand to the new device.
pub struct Invite {
    pub link: String,
    pub words: [&'static str; INVITE_WORD_COUNT],
    /// The cluster root fingerprint the invite pins and offers.
    pub root: Fingerprint,
    pub expires_at: SystemTime,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What a join did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinResult {
    /// The config pins the cluster now and the device dials the inviter to be enrolled.
    Joined {
        root: Fingerprint,
        outcome: JoinOutcome,
    },
    /// A words join: nothing is written until [`crate::Node::confirm_join`] confirms `root`.
    ConfirmRoot {
        root: Fingerprint,
        cluster_id: Fingerprint,
        /// The inviting device's fingerprint.
        inviter: Fingerprint,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    #[error("invites need an admin device; ask an admin to run syncroh device invite")]
    NotAdmin,
    #[error("the cluster spec already lists a device named {0:?}")]
    NameTaken(String),
    #[error("folder {0:?} is neither in the cluster spec nor on this device")]
    NoFolder(String),
    #[error("the invited device cannot be added to the cluster spec: {0}")]
    Spec(String),
    #[error("{MAX_OPEN_INVITES} invites are open already; use one, or wait until one expires")]
    TooManyInvites,
    #[error("this device is already in a cluster")]
    AlreadyInCluster,
    #[error("another join is running on this device")]
    JoinRunning,
    #[error(transparent)]
    Link(#[from] LinkError),
    #[error("expected {INVITE_WORD_COUNT} invite words, got {0}")]
    WordCount(usize),
    /// Counted from 1.
    #[error("invite word {0} is not in the BIP39 English word list")]
    UnknownWord(usize),
    #[error("the invite words have a bad checksum; check them for a typo")]
    BadChecksum,
    #[error(
        "could not reach the inviting device; check that the invite is still open (10 minutes, \
         one use) and that this device can reach it"
    )]
    Unreachable(#[source] SessionError),
    #[error(
        "the inviter offers cluster root sha384:{offered}, but the link names sha384:{expected}; \
         nothing was joined"
    )]
    RootMismatch {
        expected: Fingerprint,
        offered: Fingerprint,
    },
    #[error("the inviter's proof does not verify; it may not hold this invite")]
    BadInviterProof,
    #[error(transparent)]
    Refused(JoinRefused),
    #[error("pairing")]
    Session(#[from] SessionError),
    #[error("no join waits for confirmation")]
    NothingToConfirm,
    #[error(
        "the join was not confirmed within 2 minutes, but the inviter already added this \
         device; an admin must remove it (syncroh device remove) and invite it again"
    )]
    ConfirmExpired,
    #[error(
        "that is not the root fingerprint the inviter offered; nothing was written, and the \
         join still waits for the right one"
    )]
    RootNotConfirmed,
    #[error("deriving the invite keys")]
    Crypto(#[source] CryptoError),
    #[error("binding the invite's endpoint")]
    Bind(#[source] BindEndpointError),
}

/// Reads typed or pasted invite words, in any case and spacing. Errors name invite words, not
/// recovery words.
pub fn parse_invite_words(text: &str) -> Result<InviteSecret, PairingError> {
    let lower = zeroize::Zeroizing::new(text.to_lowercase());
    let words: Vec<&str> = lower.split_whitespace().collect();
    InviteSecret::from_words(&words).map_err(|error| match error {
        CryptoError::UnknownWord { position } => PairingError::UnknownWord(position + 1),
        CryptoError::BadChecksum => PairingError::BadChecksum,
        CryptoError::WrongInviteWordCount(count) => PairingError::WordCount(count),
        other => PairingError::Crypto(other),
    })
}

/// What a join lists for the inviter under `[network.addresses]`, in the file and in the
/// running config alike: its IP addresses only, since the file holds no relay URL; `None`
/// when it has none. The endpoint's address lookup keeps the full address for dialing.
pub(crate) fn recorded_inviter_address(inviter: &EndpointAddr) -> Option<EndpointAddr> {
    let mut ips = inviter.ip_addrs().copied().peekable();
    ips.peek()?;
    Some(ips.fold(EndpointAddr::new(inviter.id), EndpointAddr::with_ip_addr))
}

/// A node's open invites and its unconfirmed join.
pub(crate) struct Pairing {
    lifetime: Duration,
    /// A pause before each reply, in milliseconds; set by tests only
    /// ([`crate::Node::delay_pairing_replies`]).
    reply_delay_ms: AtomicU64,
    invites: Arc<Mutex<Invites>>,
    /// A words join waiting for [`crate::Node::confirm_join`]; also held while any join runs.
    joining: tokio::sync::Mutex<Option<joiner::Unconfirmed>>,
}

#[derive(Default)]
struct Invites {
    next: u64,
    open: BTreeMap<u64, OpenInvite>,
}

struct OpenInvite {
    endpoint: Endpoint,
    task: JoinHandle<()>,
}

impl Pairing {
    pub(crate) fn new(lifetime: Duration) -> Pairing {
        Pairing {
            lifetime,
            reply_delay_ms: AtomicU64::new(0),
            invites: Arc::default(),
            joining: tokio::sync::Mutex::new(None),
        }
    }

    /// Closes every open invite, as when the node stops.
    pub(crate) async fn close_all(&self) {
        let open = std::mem::take(&mut lock(&self.invites).open);
        for invite in open.into_values() {
            invite.task.abort();
            invite.endpoint.close().await;
        }
    }
}

impl Drop for Pairing {
    fn drop(&mut self) {
        for invite in lock(&self.invites).open.values() {
            invite.task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_join_records_the_inviters_ip_addresses_only() {
        let id = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let relay: iroh::RelayUrl = "https://relay.example".parse().unwrap();
        let ip = "192.0.2.1:7000".parse().unwrap();
        let both = EndpointAddr::new(id)
            .with_relay_url(relay.clone())
            .with_ip_addr(ip);
        assert_eq!(
            recorded_inviter_address(&both),
            Some(EndpointAddr::new(id).with_ip_addr(ip))
        );
        let relay_only = EndpointAddr::new(id).with_relay_url(relay);
        assert_eq!(recorded_inviter_address(&relay_only), None);
    }

    #[test]
    fn invite_word_errors_name_invite_words() {
        let secret = InviteSecret::from_bytes(&[5; 16]);
        let words = secret.to_words().join(" ");
        let parsed = parse_invite_words(&format!("  {}\n", words.to_uppercase())).unwrap();
        assert_eq!(parsed.as_bytes(), secret.as_bytes());

        let mut swapped: Vec<&str> = secret.to_words().to_vec();
        swapped.swap(0, 1);
        let mut unknown = secret.to_words().to_vec();
        unknown[2] = "notaword";
        let cases = [
            ("abandon ".repeat(11), "expected 12 invite words, got 11"),
            (unknown.join(" "), "invite word 3 is not"),
            (swapped.join(" "), "invite words have a bad checksum"),
        ];
        for (text, message) in cases {
            let error = parse_invite_words(&text).unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
            assert!(!error.contains("recovery"), "{error}");
        }
    }
}
