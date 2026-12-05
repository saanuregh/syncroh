// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The hello transcript: each side signs, with its ML-DSA-87 device key, a digest that binds
//! the TLS session, its own role, both endpoints, both devices and the cluster (decision 9).
//!
//! The signed message is `sign("hello", SHA-384(T))` with `T` this fixed-size layout:
//!
//! | bytes | field |
//! | --- | --- |
//! | 16 | `syncroh/hello/v1` |
//! | 32 | exporter, label `syncroh/1`, empty context |
//! | 1 | signer role: 1 dialer, 2 acceptor |
//! | 32 | dialer EndpointId |
//! | 32 | acceptor EndpointId |
//! | 48 | dialer device fingerprint |
//! | 48 | acceptor device fingerprint |
//! | 48 | cluster root fingerprint |
//!
//! Every field has a fixed size, so the layout needs no length prefixes. Parties are ordered by
//! role rather than as "self" and "peer", so both sides build the same bytes except the role:
//! a signature reflected back to its signer, or replayed with the endpoints swapped, fails.

use syncroh_core::crypto::{CryptoError, Fingerprint, PublicKey, SigningKey, sha384, verify};

use super::{Hello, PROTOCOL_VERSION};

const TRANSCRIPT_TAG: &[u8; 16] = b"syncroh/hello/v1";
const SIGNATURE_DOMAIN: &str = "hello";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Opened the connection.
    Dialer,
    Acceptor,
}

impl Role {
    fn byte(self) -> u8 {
        match self {
            Role::Dialer => 1,
            Role::Acceptor => 2,
        }
    }

    pub fn other(self) -> Role {
        match self {
            Role::Dialer => Role::Acceptor,
            Role::Acceptor => Role::Dialer,
        }
    }
}

/// One end of the connection: its iroh EndpointId and the device fingerprint the cluster spec
/// lists for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Party {
    pub endpoint_id: [u8; 32],
    pub device: Fingerprint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcript {
    pub exporter: [u8; 32],
    pub dialer: Party,
    pub acceptor: Party,
    pub root: Fingerprint,
}

impl Transcript {
    fn party(&self, role: Role) -> &Party {
        match role {
            Role::Dialer => &self.dialer,
            Role::Acceptor => &self.acceptor,
        }
    }

    /// SHA-384 of the layout in the module docs, as signed by `signer`.
    pub fn digest(&self, signer: Role) -> [u8; 48] {
        sha384(&[
            TRANSCRIPT_TAG,
            &self.exporter,
            &[signer.byte()],
            &self.dialer.endpoint_id,
            &self.acceptor.endpoint_id,
            self.dialer.device.as_bytes(),
            self.acceptor.device.as_bytes(),
            self.root.as_bytes(),
        ])
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HelloError {
    #[error("peer speaks protocol version {0}, this build speaks {PROTOCOL_VERSION}")]
    Version(u16),
    #[error("the hello key {found} is not the spec's device {expected} for this endpoint")]
    WrongDevice {
        expected: Fingerprint,
        found: Fingerprint,
    },
    #[error("the hello transcript signature does not verify")]
    BadSignature(#[source] CryptoError),
}

/// The hello `signer` sends: its key and its signature over the transcript.
pub fn sign_hello(
    key: &SigningKey,
    transcript: &Transcript,
    signer: Role,
) -> Result<Hello, CryptoError> {
    let signature = key.sign(SIGNATURE_DOMAIN, &transcript.digest(signer))?;
    Ok(Hello {
        protocol: PROTOCOL_VERSION,
        device_key: key.public(),
        transcript_sig: signature,
    })
}

/// Checks a hello sent by `signer`: the version, that its key is the device the transcript
/// names for that role, and the signature. Returns the verified key.
pub fn verify_hello(
    hello: &Hello,
    transcript: &Transcript,
    signer: Role,
) -> Result<PublicKey, HelloError> {
    if hello.protocol != PROTOCOL_VERSION {
        return Err(HelloError::Version(hello.protocol));
    }
    let key = &hello.device_key;
    let expected = transcript.party(signer).device;
    if key.fingerprint() != expected {
        return Err(HelloError::WrongDevice {
            expected,
            found: key.fingerprint(),
        });
    }
    verify(
        key,
        SIGNATURE_DOMAIN,
        &transcript.digest(signer),
        &hello.transcript_sig,
    )
    .map_err(HelloError::BadSignature)?;
    Ok(key.clone())
}
