// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serde encodings for crypto types, which carry no serde derives. Each key, signature and
//! fingerprint is stored as its algorithm id (where it has one) and raw bytes.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::{AlgorithmId, Fingerprint, PublicKey, Signature, SignatureList};

pub(crate) fn fixed_bytes<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    to_array(Vec::<u8>::deserialize(deserializer)?)
}

fn to_array<E: serde::de::Error, const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], E> {
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| E::custom(format!("expected {N} bytes, got {len}")))
}

fn algorithm<E: serde::de::Error>(id: u16) -> Result<AlgorithmId, E> {
    AlgorithmId::try_from(id).map_err(E::custom)
}

pub(crate) mod fingerprint {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(fp: &Fingerprint, s: S) -> Result<S::Ok, S::Error> {
        fp.as_bytes().as_slice().serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fingerprint, D::Error> {
        fixed_bytes(d).map(Fingerprint::from_bytes)
    }
}

pub(crate) mod public_key {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(key: &PublicKey, s: S) -> Result<S::Ok, S::Error> {
        (key.alg().id(), key.as_bytes()).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PublicKey, D::Error> {
        let (id, bytes) = <(u16, Vec<u8>)>::deserialize(d)?;
        PublicKey::from_bytes(algorithm(id)?, bytes).map_err(D::Error::custom)
    }
}

pub(crate) mod signature {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(sig: &Signature, s: S) -> Result<S::Ok, S::Error> {
        (sig.alg().id(), sig.as_bytes()).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
        let (id, bytes) = <(u16, Vec<u8>)>::deserialize(d)?;
        Ok(Signature::from_bytes(algorithm(id)?, bytes))
    }
}

pub(crate) mod signature_list {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(list: &SignatureList, s: S) -> Result<S::Ok, S::Error> {
        let items: Vec<_> = list
            .entries()
            .iter()
            .map(|(fp, sig)| (fp.as_bytes().as_slice(), sig.alg().id(), sig.as_bytes()))
            .collect();
        items.serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SignatureList, D::Error> {
        let items = Vec::<(Vec<u8>, u16, Vec<u8>)>::deserialize(d)?;
        let mut list = SignatureList::new();
        for (fp, id, bytes) in items {
            list.push(
                Fingerprint::from_bytes(to_array(fp)?),
                Signature::from_bytes(algorithm(id)?, bytes),
            );
        }
        Ok(list)
    }
}

/// Direct impls with the same encodings as the `with` modules above, for types that embed these
/// values (protocol messages, `BatchRequest`). Stored types keep their `with` attributes, so
/// stored bytes do not change.
impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        fingerprint::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        fingerprint::deserialize(d)
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        public_key::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        public_key::deserialize(d)
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        signature::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        signature::deserialize(d)
    }
}

impl Serialize for SignatureList {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        signature_list::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for SignatureList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        signature_list::deserialize(d)
    }
}
