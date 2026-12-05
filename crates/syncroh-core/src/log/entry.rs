// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log entry types, their canonical encoding and their hash.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::LogError;
use crate::crypto::{FINGERPRINT_LEN, Fingerprint, PublicKey, SignatureList, SigningKey, sha384};
use crate::spec::{ClusterSpec, FINGERPRINT_PREFIX, SpecError, decode_hex};
use crate::wire;

pub const ENTRY_VERSION: u32 = 1;
const ENTRY_HASH_PREFIX: &[u8] = b"syncroh/log-entry/v1\0";
pub(super) const SIGNATURE_DOMAIN: &str = "log-entry";

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LogHash([u8; FINGERPRINT_LEN]);

impl LogHash {
    /// The parent named by the genesis entry.
    pub const ZERO: LogHash = LogHash([0; FINGERPRINT_LEN]);

    pub fn from_bytes(bytes: [u8; FINGERPRINT_LEN]) -> LogHash {
        LogHash(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.0
    }
}

impl fmt::Display for LogHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(FINGERPRINT_PREFIX)?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for LogHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LogHash({self})")
    }
}

impl FromStr for LogHash {
    type Err = SpecError;

    fn from_str(text: &str) -> Result<LogHash, SpecError> {
        text.strip_prefix(FINGERPRINT_PREFIX)
            .and_then(decode_hex::<FINGERPRINT_LEN>)
            .map(LogHash)
            .ok_or_else(|| SpecError::InvalidLogHash(text.to_owned()))
    }
}

impl Serialize for LogHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LogHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<LogHash, D::Error> {
        wire::fixed_bytes(deserializer).map(LogHash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryBody {
    Genesis {
        #[serde(with = "wire::public_key")]
        root: PublicKey,
        cluster_name: String,
    },
    AdminCert {
        #[serde(with = "wire::fingerprint")]
        device: Fingerprint,
        #[serde(with = "wire::public_key")]
        key: PublicKey,
    },
    AdminRevoke {
        #[serde(with = "wire::fingerprint")]
        device: Fingerprint,
    },
    SpecUpdate {
        spec: ClusterSpec,
    },
    Merge {
        other_parent: LogHash,
        spec: ClusterSpec,
    },
    Snapshot {
        head: LogHash,
        /// Encoded entries, kept as bytes so decoding never recurses into nested snapshots.
        retained: Vec<Vec<u8>>,
    },
    RootRotate {
        #[serde(with = "wire::public_key")]
        new_root: PublicKey,
    },
    TombstoneAck {
        #[serde(with = "wire::fingerprint")]
        device: Fingerprint,
        folder: String,
        seq: u64,
    },
}

impl EntryBody {
    pub fn kind(&self) -> &'static str {
        match self {
            EntryBody::Genesis { .. } => "genesis",
            EntryBody::AdminCert { .. } => "admin certificate",
            EntryBody::AdminRevoke { .. } => "admin revocation",
            EntryBody::SpecUpdate { .. } => "spec update",
            EntryBody::Merge { .. } => "merge",
            EntryBody::Snapshot { .. } => "snapshot",
            EntryBody::RootRotate { .. } => "root rotation",
            EntryBody::TombstoneAck { .. } => "tombstone acknowledgement",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub version: u32,
    pub parent: LogHash,
    pub body: EntryBody,
    #[serde(with = "wire::signature_list")]
    pub signatures: SignatureList,
}

#[derive(Serialize)]
struct HashedFields<'a> {
    version: u32,
    parent: &'a LogHash,
    body: &'a EntryBody,
}

impl Entry {
    pub fn new(parent: LogHash, body: EntryBody) -> Entry {
        Entry {
            version: ENTRY_VERSION,
            parent,
            body,
            signatures: SignatureList::new(),
        }
    }

    /// SHA-384 over a domain prefix and the postcard encoding of version, parent and body.
    /// Signatures are outside the hash, so co-signers can be added later (decision 45).
    pub fn hash(&self) -> Result<LogHash, LogError> {
        let fields = HashedFields {
            version: self.version,
            parent: &self.parent,
            body: &self.body,
        };
        let encoded = postcard::to_allocvec(&fields)?;
        Ok(LogHash(sha384(&[ENTRY_HASH_PREFIX, &encoded])))
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), LogError> {
        let hash = self.hash()?;
        let signature = key.sign(SIGNATURE_DOMAIN, hash.as_bytes())?;
        self.signatures.push(key.public().fingerprint(), signature);
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, LogError> {
        Ok(postcard::to_allocvec(self)?)
    }

    /// Reads the version first, so a newer entry fails as `UnknownVersion` rather than as a
    /// decoding error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Entry, LogError> {
        let (version, _) = postcard::take_from_bytes::<u32>(bytes)?;
        check_version(version)?;
        let (entry, rest) = postcard::take_from_bytes::<Entry>(bytes)?;
        if !rest.is_empty() {
            return Err(LogError::TrailingBytes);
        }
        Ok(entry)
    }
}

pub(super) fn check_version(version: u32) -> Result<(), LogError> {
    if version == ENTRY_VERSION {
        Ok(())
    } else {
        Err(LogError::UnknownVersion(version))
    }
}
