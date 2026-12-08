// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Invite secrets and the pairing proofs built from them (decisions 11, 13 and 14).
//!
//! An invite secret is 128 random bits, shown as a link or as 12 BIP39 English words. Two keys
//! come from it through HKDF-SHA-384 (salt `syncroh/v1`, as [`Seed::derive`]):
//!
//! - info `invite-address`, 32 bytes: the secret key of the inviter's temporary Ed25519
//!   endpoint, so the joiner can derive the endpoint to dial from the secret alone.
//! - info `invite-mac`, 48 bytes: the HMAC-SHA-384 key each side uses to prove it knows the
//!   secret, over [`PairTranscript::digest`].
//!
//! # Transcript layout
//!
//! [`PairTranscript::digest`] is SHA-384 of this fixed-size layout:
//!
//! | bytes | field |
//! | --- | --- |
//! | 14 | `syncroh-pair-1` |
//! | 32 | exporter, label `syncroh/pair/1`, empty context |
//! | 1 | prover role: 1 joiner, 2 inviter |
//! | 48 | joiner device fingerprint |
//! | 48 | inviter device fingerprint |
//! | 32 | joiner EndpointId |
//! | 48 | root fingerprint |
//! | 48 | cluster ID |
//!
//! Every field has a fixed size, so the layout needs no length prefixes. Parties are ordered by
//! role, so both sides build the same bytes except the role byte: a proof reflected back to the
//! side that made it fails.
//!
//! [`Seed::derive`]: crate::crypto::Seed::derive

use std::fmt;

use aws_lc_rs::hmac::{self, HMAC_SHA384};
use aws_lc_rs::rand;
use zeroize::Zeroizing;

use crate::crypto::{
    CryptoError, Fingerprint, derive_key, entropy_to_words, sha384, words_to_entropy,
};

pub const INVITE_SECRET_LEN: usize = 16;
pub const INVITE_WORD_COUNT: usize = 12;

const ADDRESS_LABEL: &str = "invite-address";
const MAC_LABEL: &str = "invite-mac";
const MAC_KEY_LEN: usize = 48;
const TRANSCRIPT_TAG: &[u8; 14] = b"syncroh-pair-1";

pub struct InviteSecret(Zeroizing<[u8; INVITE_SECRET_LEN]>);

impl InviteSecret {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; INVITE_SECRET_LEN]);
        rand::fill(bytes.as_mut()).map_err(CryptoError::Random)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: &[u8; INVITE_SECRET_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; INVITE_SECRET_LEN] {
        &self.0
    }

    /// 12 BIP39 English words: the 128-bit secret plus a 4-bit checksum.
    pub fn to_words(&self) -> [&'static str; INVITE_WORD_COUNT] {
        entropy_to_words(self.as_bytes())
    }

    pub fn from_words(words: &[&str]) -> Result<Self, CryptoError> {
        words_to_entropy::<INVITE_SECRET_LEN, INVITE_WORD_COUNT>(
            words,
            CryptoError::WrongInviteWordCount,
        )
        .map(Self)
    }

    /// HKDF-SHA-384, salt `syncroh/v1`, info `invite-address`: the temporary endpoint's
    /// Ed25519 secret key bytes.
    pub fn address_key(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let mut key = Zeroizing::new([0u8; 32]);
        derive_key(self.as_bytes(), ADDRESS_LABEL, key.as_mut())?;
        Ok(key)
    }

    /// HKDF-SHA-384, salt `syncroh/v1`, info `invite-mac`, 48 bytes (the SHA-384 output size).
    pub fn mac_key(&self) -> Result<MacKey, CryptoError> {
        let mut key = Zeroizing::new([0u8; MAC_KEY_LEN]);
        derive_key(self.as_bytes(), MAC_LABEL, key.as_mut())?;
        Ok(MacKey(hmac::Key::new(HMAC_SHA384, key.as_ref())))
    }
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteSecret(..)")
    }
}

/// The side that makes a pairing proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PairRole {
    Joiner = 1,
    Inviter = 2,
}

/// What both pairing proofs bind; see the module docs for the byte layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairTranscript {
    /// TLS exporter, label `syncroh/pair/1`, empty context.
    pub exporter: [u8; 32],
    pub joiner: Fingerprint,
    pub joiner_endpoint: [u8; 32],
    pub inviter: Fingerprint,
    pub root: Fingerprint,
    pub cluster_id: Fingerprint,
}

impl PairTranscript {
    /// SHA-384 of the layout in the module docs, as proven by `role`.
    pub fn digest(&self, role: PairRole) -> [u8; 48] {
        sha384(&[
            TRANSCRIPT_TAG,
            &self.exporter,
            &[role as u8],
            self.joiner.as_bytes(),
            self.inviter.as_bytes(),
            &self.joiner_endpoint,
            self.root.as_bytes(),
            self.cluster_id.as_bytes(),
        ])
    }
}

/// HMAC-SHA-384 key from [`InviteSecret::mac_key`]. aws-lc wipes the key state when it drops.
pub struct MacKey(hmac::Key);

impl MacKey {
    pub fn sign(&self, digest: &[u8; 48]) -> [u8; 48] {
        let mut tag = [0u8; 48];
        tag.copy_from_slice(hmac::sign(&self.0, digest).as_ref());
        tag
    }

    /// Compares in constant time; a tag of the wrong length fails.
    pub fn verify(&self, digest: &[u8; 48], mac: &[u8]) -> bool {
        hmac::verify(&self.0, digest, mac).is_ok()
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(..)")
    }
}
