// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log entry types, their canonical encoding and their hash.

use std::fmt;
use std::str::FromStr;

use serde::de::{Error as _, SeqAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::LogError;
use super::threshold::THRESHOLD_VERSION;
use crate::crypto::{FINGERPRINT_LEN, Fingerprint, PublicKey, SignatureList, SigningKey, sha384};
use crate::spec::{
    ClusterSpec, DeviceEntry, FINGERPRINT_PREFIX, FolderEntry, PolicyFile, SpecError, decode_hex,
};
use crate::wire;

/// The newest entry version this build reads and writes. New entries use the lowest version
/// that can carry them ([`EntryBody::needed_version`]).
pub const ENTRY_VERSION: u32 = 2;
/// The M1 entry version.
pub const FIRST_VERSION: u32 = 1;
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

/// A log entry's body. `S` is how its spec is encoded: [`ClusterSpec`] in entries of version 2
/// and later, `SpecV1` (without `min_version`) in version-1 entries, so M1 bytes and hashes
/// never change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryBodyOf<S> {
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
        spec: S,
    },
    Merge {
        other_parent: LogHash,
        spec: S,
    },
    /// Signed by the root of `head`'s branch; its parent is `head`.
    Snapshot {
        head: LogHash,
        state: Box<SnapshotState>,
    },
    /// Signed by the branch's current root and by `new_root`.
    RootRotate {
        #[serde(with = "wire::public_key")]
        new_root: PublicKey,
    },
    /// Retired and unused: acknowledgements travel as relayed `ack::SignedAck`s instead (M2
    /// decision 3), since log entries for them would fork the log constantly. Kept so the
    /// variant order, and the bytes of the variants above, stay as they are; never created,
    /// and refused on arrival.
    TombstoneAck {
        #[serde(with = "wire::fingerprint")]
        device: Fingerprint,
        folder: String,
        seq: u64,
    },
}

pub type EntryBody = EntryBodyOf<ClusterSpec>;

/// What a device needs to verify and continue the log from a snapshot's head without the
/// entries before it. Entries are kept encoded, so decoding one never recurses into a nested
/// snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotState {
    /// The genesis entry.
    pub genesis: Vec<u8>,
    /// Every root rotation on the head's branch, oldest first: the chain from the genesis
    /// root to `root`.
    pub rotations: Vec<Vec<u8>>,
    /// The root-signed certificate of every admin key live at the head, by device.
    pub admin_certs: Vec<Vec<u8>>,
    /// The head's spec.
    pub spec: ClusterSpec,
    /// The head's root, which signs the snapshot.
    #[serde(with = "wire::public_key")]
    pub root: PublicKey,
    /// How many snapshots lead to this one, itself included: one more than the newest
    /// snapshot on its head's branch (or the log's start), 1 for the first. A device only
    /// ever restarts from a higher one, so an older snapshot never replaces a newer one.
    pub height: u64,
}

impl<S> EntryBodyOf<S> {
    pub fn kind(&self) -> &'static str {
        match self {
            EntryBodyOf::Genesis { .. } => "genesis",
            EntryBodyOf::AdminCert { .. } => "admin certificate",
            EntryBodyOf::AdminRevoke { .. } => "admin revocation",
            EntryBodyOf::SpecUpdate { .. } => "spec update",
            EntryBodyOf::Merge { .. } => "merge",
            EntryBodyOf::Snapshot { .. } => "snapshot",
            EntryBodyOf::RootRotate { .. } => "root rotation",
            EntryBodyOf::TombstoneAck { .. } => "tombstone acknowledgement",
        }
    }

    fn map_spec<T>(self, convert: impl Fn(S) -> T) -> EntryBodyOf<T> {
        match self {
            EntryBodyOf::Genesis { root, cluster_name } => {
                EntryBodyOf::Genesis { root, cluster_name }
            }
            EntryBodyOf::AdminCert { device, key } => EntryBodyOf::AdminCert { device, key },
            EntryBodyOf::AdminRevoke { device } => EntryBodyOf::AdminRevoke { device },
            EntryBodyOf::SpecUpdate { spec } => EntryBodyOf::SpecUpdate {
                spec: convert(spec),
            },
            EntryBodyOf::Merge { other_parent, spec } => EntryBodyOf::Merge {
                other_parent,
                spec: convert(spec),
            },
            EntryBodyOf::Snapshot { head, state } => EntryBodyOf::Snapshot { head, state },
            EntryBodyOf::RootRotate { new_root } => EntryBodyOf::RootRotate { new_root },
            EntryBodyOf::TombstoneAck {
                device,
                folder,
                seq,
            } => EntryBodyOf::TombstoneAck {
                device,
                folder,
                seq,
            },
        }
    }
}

impl EntryBody {
    /// The lowest entry version that can carry this body: 2 for a root rotation, a snapshot
    /// or a spec whose `min_version` is above 1, otherwise 1.
    pub fn needed_version(&self) -> u32 {
        match self {
            EntryBody::RootRotate { .. } | EntryBody::Snapshot { .. } => 2,
            EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. }
                if spec.min_version > FIRST_VERSION =>
            {
                2
            }
            _ => FIRST_VERSION,
        }
    }

    fn to_v1(&self) -> EntryBodyOf<SpecV1> {
        self.clone().map_spec(SpecV1::from)
    }
}

/// A spec as version-1 entries encode it: [`ClusterSpec`] without `min_version` and
/// `absence_limit_days`, and folders without `send_only`, which need `min_version` 2 and so a
/// version-2 entry.
#[derive(Serialize, Deserialize)]
struct SpecV1 {
    format: u32,
    base: Option<LogHash>,
    devices: Vec<DeviceEntry>,
    admins: Vec<String>,
    folders: Vec<FolderV1>,
    approvals: u32,
    policies: Vec<PolicyFile>,
}

#[derive(Serialize, Deserialize)]
struct FolderV1 {
    id: String,
    devices: Vec<String>,
    groups: Vec<String>,
    receive_only: Vec<String>,
}

impl From<ClusterSpec> for SpecV1 {
    fn from(spec: ClusterSpec) -> SpecV1 {
        SpecV1 {
            format: spec.format,
            base: spec.base,
            devices: spec.devices,
            admins: spec.admins,
            folders: spec
                .folders
                .into_iter()
                .map(|folder| FolderV1 {
                    id: folder.id,
                    devices: folder.devices,
                    groups: folder.groups,
                    receive_only: folder.receive_only,
                })
                .collect(),
            approvals: spec.approvals,
            policies: spec.policies,
        }
    }
}

impl From<SpecV1> for ClusterSpec {
    fn from(spec: SpecV1) -> ClusterSpec {
        ClusterSpec {
            format: spec.format,
            base: spec.base,
            devices: spec.devices,
            admins: spec.admins,
            folders: spec
                .folders
                .into_iter()
                .map(|folder| FolderEntry {
                    id: folder.id,
                    devices: folder.devices,
                    groups: folder.groups,
                    receive_only: folder.receive_only,
                    send_only: Vec::new(),
                })
                .collect(),
            approvals: spec.approvals,
            policies: spec.policies,
            min_version: FIRST_VERSION,
            absence_limit_days: crate::spec::DEFAULT_ABSENCE_LIMIT_DAYS,
        }
    }
}

/// Encoded as version, parent, body and signatures in that order; the body's layout depends on
/// the version (see [`EntryBodyOf`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub version: u32,
    pub parent: LogHash,
    pub body: EntryBody,
    pub signatures: SignatureList,
}

const ENTRY_FIELDS: [&str; 4] = ["version", "parent", "body", "signatures"];

impl Serialize for Entry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("Entry", ENTRY_FIELDS.len())?;
        fields.serialize_field("version", &self.version)?;
        fields.serialize_field("parent", &self.parent)?;
        if self.version == FIRST_VERSION {
            fields.serialize_field("body", &self.body.to_v1())?;
        } else {
            fields.serialize_field("body", &self.body)?;
        }
        fields.serialize_field("signatures", &self.signatures)?;
        fields.end()
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Entry, D::Error> {
        deserializer.deserialize_struct("Entry", &ENTRY_FIELDS, EntryVisitor)
    }
}

struct EntryVisitor;

impl<'de> Visitor<'de> for EntryVisitor {
    type Value = Entry;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a log entry")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Entry, A::Error> {
        let missing = |index| A::Error::invalid_length(index, &self);
        let version: u32 = seq.next_element()?.ok_or_else(|| missing(0))?;
        let parent = seq.next_element()?.ok_or_else(|| missing(1))?;
        let body = if version == FIRST_VERSION {
            seq.next_element::<EntryBodyOf<SpecV1>>()?
                .map(|body| body.map_spec(ClusterSpec::from))
        } else {
            seq.next_element::<EntryBody>()?
        };
        let body = body.ok_or_else(|| missing(2))?;
        let signatures = seq.next_element()?.ok_or_else(|| missing(3))?;
        Ok(Entry {
            version,
            parent,
            body,
            signatures,
        })
    }
}

#[derive(Serialize)]
struct HashedFields<'a, S> {
    version: u32,
    parent: &'a LogHash,
    body: &'a EntryBodyOf<S>,
}

impl Entry {
    /// An unsigned entry at the lowest version that can carry `body`, so entries an M1 device
    /// can read stay readable by it.
    pub fn new(parent: LogHash, body: EntryBody) -> Entry {
        Entry {
            version: body.needed_version(),
            parent,
            body,
            signatures: SignatureList::new(),
        }
    }

    /// An unsigned entry for a log whose effective `approvals` is given: as [`Entry::new`],
    /// except that with `approvals` above 1 a change held to the approval threshold (a spec
    /// update, merge or admin revocation) is version 2 and its spec's `min_version` at least
    /// 2, so it is checked under the M2 rules and only M2 devices take it. A spec that sets
    /// `approvals` above 1 raises `min_version` the same way
    /// ([`ClusterSpec::needed_for_approvals`]), so the threshold holds from that entry on.
    pub fn with_approvals(parent: LogHash, approvals: u32, mut body: EntryBody) -> Entry {
        let held = approvals > 1;
        let version = match &mut body {
            EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. } => {
                let needed = if held {
                    THRESHOLD_VERSION
                } else {
                    spec.needed_for_approvals()
                };
                spec.min_version = spec.min_version.max(needed);
                needed
            }
            EntryBody::AdminRevoke { .. } if held => THRESHOLD_VERSION,
            _ => FIRST_VERSION,
        };
        let mut entry = Entry::new(parent, body);
        entry.version = entry.version.max(version);
        entry
    }

    /// SHA-384 over a domain prefix and the postcard encoding of version, parent and body.
    /// Signatures are outside the hash, so co-signers can be added later (decision 45).
    pub fn hash(&self) -> Result<LogHash, LogError> {
        let encoded = if self.version == FIRST_VERSION {
            postcard::to_allocvec(&HashedFields {
                version: self.version,
                parent: &self.parent,
                body: &self.body.to_v1(),
            })?
        } else {
            postcard::to_allocvec(&HashedFields {
                version: self.version,
                parent: &self.parent,
                body: &self.body,
            })?
        };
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
    if (FIRST_VERSION..=ENTRY_VERSION).contains(&version) {
        Ok(())
    } else {
        Err(LogError::UnknownVersion(version))
    }
}
