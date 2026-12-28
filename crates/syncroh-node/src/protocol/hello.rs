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
//! | 32 | exporter, label the negotiated ALPN (`syncroh/2`, `syncroh/3` or `syncroh/4`), empty context |
//! | 1 | signer role: 1 dialer, 2 acceptor, 3 enrolling dialer |
//! | 32 | dialer EndpointId |
//! | 32 | acceptor EndpointId |
//! | 48 | dialer device fingerprint |
//! | 48 | acceptor device fingerprint |
//! | 48 | cluster ID: the genesis root fingerprint (`cluster.id`) |
//!
//! The hello also carries the negotiated version's number ([`Version::number`]), which must
//! match. A `syncroh/2` connection signs exactly the bytes it always did; a `syncroh/3` or
//! `syncroh/4` one differs only in the exporter's label, and the exporter binds the whole TLS
//! handshake, including the ALPN it chose.
//!
//! Every field has a fixed size, so the layout needs no length prefixes. Parties are ordered by
//! role rather than as "self" and "peer", so both sides build the same bytes except the role:
//! a signature reflected back to its signer, or replayed with the endpoints swapped, fails.
//!
//! # The enrolling dialer's variant
//!
//! A device without a membership log that dials a member to enroll itself (`transport::
//! enroll`) cannot know the acceptor's device fingerprint, which only the log holds. It signs
//! the same layout with role byte 3 and 48 zero bytes as the acceptor fingerprint; every other
//! field is as above, so the signature still binds this TLS session (exporter), both
//! EndpointIds as TLS authenticated them, its own fingerprint and the cluster ID. The
//! acceptor answers with a normal role-2 hello, which the dialer checks against the key it
//! presents and later against the log.
//!
//! - Cross-role confusion: the role byte differs from both normal roles, so a variant
//!   signature never verifies as a normal dialer's or acceptor's hello, nor a normal one as the
//!   variant; and no honest party signs a zero acceptor fingerprint in a normal transcript.
//! - Reflection: an acceptor never signs role 3, and the dialer accepts only a role-2 answer,
//!   so neither side's signature can be sent back as the other's.
//! - Replay: the exporter is unique to the TLS session, as for normal hellos.
//! - What it gives up: the dialer's signature does not name the acceptor's device key, only its
//!   EndpointId. The acceptor is tied to its key by its own hello, and the dialer requires the
//!   verified log to list that key's fingerprint with that EndpointId.

use syncroh_core::crypto::{CryptoError, Fingerprint, PublicKey, SigningKey, sha384, verify};

use super::{Hello, Version};

const TRANSCRIPT_TAG: &[u8; 16] = b"syncroh/hello/v1";
const SIGNATURE_DOMAIN: &str = "hello";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Opened the connection.
    Dialer,
    Acceptor,
}

/// The role byte of the enrolling dialer's variant transcript.
const ENROLLING_DIALER: u8 = 3;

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
    pub cluster_id: Fingerprint,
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
        self.digest_with(signer.byte(), &self.acceptor.device)
    }

    /// SHA-384 of the enrolling dialer's variant: role byte 3 and a zero acceptor fingerprint;
    /// `self.acceptor.device` is ignored.
    pub fn enrolling_digest(&self) -> [u8; 48] {
        self.digest_with(ENROLLING_DIALER, &Fingerprint::from_bytes([0; 48]))
    }

    fn digest_with(&self, role: u8, acceptor_device: &Fingerprint) -> [u8; 48] {
        sha384(&[
            TRANSCRIPT_TAG,
            &self.exporter,
            &[role],
            &self.dialer.endpoint_id,
            &self.acceptor.endpoint_id,
            self.dialer.device.as_bytes(),
            acceptor_device.as_bytes(),
            self.cluster_id.as_bytes(),
        ])
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HelloError {
    #[error("the peer's hello announces protocol version {found}, the connection runs {expected}")]
    Version { found: u16, expected: u16 },
    #[error("the hello key {found} is not the spec's device {expected} for this endpoint")]
    WrongDevice {
        expected: Fingerprint,
        found: Fingerprint,
    },
    #[error("the hello transcript signature does not verify")]
    BadSignature(#[source] CryptoError),
}

/// The hello `signer` sends on a connection running `version`: its key and its signature over
/// the transcript.
pub fn sign_hello(
    key: &SigningKey,
    transcript: &Transcript,
    signer: Role,
    version: Version,
) -> Result<Hello, CryptoError> {
    let signature = key.sign(SIGNATURE_DOMAIN, &transcript.digest(signer))?;
    Ok(Hello {
        protocol: version.number(),
        device_key: key.public(),
        transcript_sig: signature,
    })
}

/// The hello of an enrolling dialer: its key and its signature over the variant transcript.
pub fn sign_enrolling_hello(
    key: &SigningKey,
    transcript: &Transcript,
    version: Version,
) -> Result<Hello, CryptoError> {
    let signature = key.sign(SIGNATURE_DOMAIN, &transcript.enrolling_digest())?;
    Ok(Hello {
        protocol: version.number(),
        device_key: key.public(),
        transcript_sig: signature,
    })
}

/// Checks an enrolling dialer's hello: the version, that its key is the dialer the transcript
/// names, and the signature over the variant transcript. Returns the verified key.
pub fn verify_enrolling_hello(
    hello: &Hello,
    transcript: &Transcript,
    version: Version,
) -> Result<PublicKey, HelloError> {
    check_hello(
        hello,
        version,
        &transcript.dialer.device,
        &transcript.enrolling_digest(),
    )
}

/// Checks a hello sent by `signer`: the version, that its key is the device the transcript
/// names for that role, and the signature. Returns the verified key.
pub fn verify_hello(
    hello: &Hello,
    transcript: &Transcript,
    signer: Role,
    version: Version,
) -> Result<PublicKey, HelloError> {
    check_hello(
        hello,
        version,
        &transcript.party(signer).device,
        &transcript.digest(signer),
    )
}

fn check_hello(
    hello: &Hello,
    version: Version,
    expected: &Fingerprint,
    digest: &[u8; 48],
) -> Result<PublicKey, HelloError> {
    if hello.protocol != version.number() {
        return Err(HelloError::Version {
            found: hello.protocol,
            expected: version.number(),
        });
    }
    let key = &hello.device_key;
    if key.fingerprint() != *expected {
        return Err(HelloError::WrongDevice {
            expected: *expected,
            found: key.fingerprint(),
        });
    }
    verify(key, SIGNATURE_DOMAIN, digest, &hello.transcript_sig)
        .map_err(HelloError::BadSignature)?;
    Ok(key.clone())
}

#[cfg(test)]
mod tests {
    use syncroh_core::crypto::Seed;

    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), "device").unwrap()
    }

    /// A variant hello verifies only as the variant, and a normal one never as the variant,
    /// in either role or with the real or the zero acceptor fingerprint.
    #[test]
    fn enrolling_and_normal_hellos_do_not_cross() {
        let (dialer, acceptor) = (key(1), key(2));
        let transcript = Transcript {
            exporter: [9; 32],
            dialer: Party {
                endpoint_id: [1; 32],
                device: dialer.public().fingerprint(),
            },
            acceptor: Party {
                endpoint_id: [2; 32],
                device: acceptor.public().fingerprint(),
            },
            cluster_id: key(3).public().fingerprint(),
        };
        let zeroed = Transcript {
            acceptor: Party {
                device: Fingerprint::from_bytes([0; 48]),
                ..transcript.acceptor
            },
            ..transcript
        };

        let enrolling = sign_enrolling_hello(&dialer, &transcript, Version::CURRENT).unwrap();
        assert!(verify_enrolling_hello(&enrolling, &transcript, Version::CURRENT).is_ok());
        assert!(verify_enrolling_hello(&enrolling, &zeroed, Version::CURRENT).is_ok());
        for candidate in [&transcript, &zeroed] {
            for role in [Role::Dialer, Role::Acceptor] {
                assert!(verify_hello(&enrolling, candidate, role, Version::CURRENT).is_err());
            }
        }

        for (signer, role) in [(&dialer, Role::Dialer), (&acceptor, Role::Acceptor)] {
            for candidate in [&transcript, &zeroed] {
                let normal = sign_hello(signer, candidate, role, Version::CURRENT).unwrap();
                assert!(verify_enrolling_hello(&normal, &transcript, Version::CURRENT).is_err());
            }
        }

        let other_session = Transcript {
            exporter: [8; 32],
            ..transcript
        };
        assert!(verify_enrolling_hello(&enrolling, &other_session, Version::CURRENT).is_err());
    }
}
