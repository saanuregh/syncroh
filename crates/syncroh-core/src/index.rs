// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Index records, version vectors and origin-signed record batches.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::crypto::{CryptoError, Fingerprint, PublicKey, Signature, SigningKey, verify};
use crate::paths::{InvalidReason, NfcPath};
use crate::wire;

pub const MAX_BATCH_RECORDS: usize = 1000;
const BATCH_DOMAIN: &str = "index-batch";
/// Base chunks sign another message, so every other batch keeps its M1 bytes and signature.
const BASE_DOMAIN: &str = "index-base";

/// The first 8 bytes of a device fingerprint, big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceShort(pub u64);

impl DeviceShort {
    pub fn of(fingerprint: &Fingerprint) -> DeviceShort {
        let mut first = [0u8; 8];
        first.copy_from_slice(&fingerprint.as_bytes()[..8]);
        DeviceShort(u64::from_be_bytes(first))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("version counter of device {0:?} is at its maximum")]
pub struct CounterOverflow(pub DeviceShort);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorOrder {
    Equal,
    Greater,
    Lesser,
    Concurrent,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionVector(BTreeMap<DeviceShort, u64>);

impl VersionVector {
    pub fn new() -> VersionVector {
        VersionVector::default()
    }

    pub fn get(&self, device: DeviceShort) -> u64 {
        self.0.get(&device).copied().unwrap_or(0)
    }

    pub fn iter(&self) -> impl Iterator<Item = (DeviceShort, u64)> + '_ {
        self.0.iter().map(|(&device, &counter)| (device, counter))
    }

    /// Decision 30: the counter becomes max(counter + 1, unix time), so a device that lost its
    /// index still counts past its old values. Refuses rather than saturating: a saturated
    /// counter would never again produce a newer vector.
    pub fn bump(&mut self, device: DeviceShort, now_unix_secs: u64) -> Result<(), CounterOverflow> {
        let counter = self.0.entry(device).or_insert(0);
        let next = counter.checked_add(1).ok_or(CounterOverflow(device))?;
        *counter = next.max(now_unix_secs);
        Ok(())
    }

    pub fn merge(&self, other: &VersionVector) -> VersionVector {
        let mut merged = self.clone();
        for (&device, &counter) in &other.0 {
            let entry = merged.0.entry(device).or_insert(0);
            *entry = (*entry).max(counter);
        }
        merged
    }

    pub fn compare(&self, other: &VersionVector) -> VectorOrder {
        let devices = self.0.keys().chain(other.0.keys());
        let (mut greater, mut lesser) = (false, false);
        for &device in devices {
            match self.get(device).cmp(&other.get(device)) {
                std::cmp::Ordering::Greater => greater = true,
                std::cmp::Ordering::Less => lesser = true,
                std::cmp::Ordering::Equal => {}
            }
        }
        match (greater, lesser) {
            (false, false) => VectorOrder::Equal,
            (true, false) => VectorOrder::Greater,
            (false, true) => VectorOrder::Lesser,
            (true, true) => VectorOrder::Concurrent,
        }
    }

    /// True when every change in `self` is also in `other`.
    pub fn seen_by(&self, other: &VersionVector) -> bool {
        matches!(
            self.compare(other),
            VectorOrder::Equal | VectorOrder::Lesser
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

/// This device's relation to a path; never sent to peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalState {
    Present,
    Ignored,
    /// Known but not stored here (decision 46); M1 never sets it.
    NotStored,
    /// The local copy is unknown until the next scan, as after a pattern stops ignoring the
    /// path: a missing file is pulled, never deleted.
    NeedsScan,
    Invalid(InvalidReason),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: NfcPath,
    pub kind: Kind,
    pub deleted: bool,
    pub size: u64,
    pub mtime_ns: i64,
    pub exec: bool,
    pub symlink_target: Option<String>,
    /// BLAKE3 root of the file content.
    pub content: Option<[u8; 32]>,
    pub version: VersionVector,
    /// The version at the last change of content, kind or deletion (decision 53).
    pub content_version: VersionVector,
    /// The version at the last change of `exec`, so a mode change merges on its own.
    pub mode_version: VersionVector,
    pub modified_by: DeviceShort,
    pub sequence: u64,
}

impl FileRecord {
    /// Both deleted, whatever their kinds, or the same kind and bytes; mtime and mode are
    /// metadata. A file without a known hash never matches, so it can't be merged away.
    pub fn same_content(&self, other: &FileRecord) -> bool {
        if self.deleted || other.deleted {
            return self.deleted && other.deleted;
        }
        if self.kind != other.kind {
            return false;
        }
        match self.kind {
            Kind::Dir => true,
            Kind::Symlink => self.symlink_target == other.symlink_target,
            Kind::File => self.content.is_some() && self.content == other.content,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingAction {
    /// The file was here and is gone: a local delete.
    Tombstone,
    /// The file was never here or its local copy is unknown: fetch it.
    Pull,
    Leave,
}

/// A record as this device's index holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub record: FileRecord,
    pub local: LocalState,
    /// The on-disk spelling when it differs from the NFC key (decision 38).
    pub disk_name: Option<Vec<u8>>,
}

impl IndexEntry {
    /// Whether nothing is on disk at the path of a step that stored this entry.
    pub(crate) fn frees_name(&self) -> bool {
        self.record.deleted || self.local != LocalState::Present
    }

    /// What a scan does when the path is not on disk.
    pub fn missing_on_disk(&self) -> MissingAction {
        if self.record.deleted {
            return MissingAction::Leave;
        }
        match self.local {
            LocalState::Present => MissingAction::Tombstone,
            LocalState::NeedsScan => MissingAction::Pull,
            LocalState::Ignored | LocalState::NotStored | LocalState::Invalid(_) => {
                MissingAction::Leave
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BatchError {
    #[error("batch has {0} records, over the limit of {MAX_BATCH_RECORDS}")]
    TooManyRecords(usize),
    #[error("record {index} has sequence {actual}, expected {expected}")]
    SequenceGap {
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("record {index} would need a sequence number past the maximum")]
    SequenceOverflow { index: usize },
    #[error("the batch's public key does not match its author fingerprint")]
    AuthorMismatch,
    #[error("a base must be the first batch of the epoch after the one it replaces")]
    MisplacedBase,
    #[error("encoding the batch failed")]
    Encode(#[source] postcard::Error),
    #[error("batch signature")]
    Crypto(#[source] CryptoError),
}

/// Records a device publishes, signed by it so any device may relay them (decision 51): its own
/// changes, and resolutions of conflicts it merged (decision 64). The signer is `author`; a
/// record's `modified_by` names its content's author, which for a resolution may be another
/// device. The batch carries the author's public key, because the cluster spec holds only
/// fingerprints and a relayed batch may come from a device this one never connected to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBatch {
    #[serde(with = "wire::fingerprint")]
    pub author: Fingerprint,
    #[serde(with = "wire::public_key")]
    pub author_key: PublicKey,
    pub folder: String,
    pub epoch: u64,
    pub first_seq: u64,
    pub records: Vec<FileRecord>,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
    /// Set on the first batch of a base (M2 decision 2) and covered by its signature. Never
    /// part of the encoding, so every other batch keeps its M1 bytes: the wire and the store
    /// carry a base's first batch as a [`BaseChunk`], and encoding a batch with a base fails.
    #[serde(skip_deserializing, serialize_with = "refuse_base")]
    pub base: Option<BaseInfo>,
}

/// What the first batch of a base states. A base is an author's compaction of its own history:
/// a new epoch, `replaced_epoch + 1`, from sequence 1, holding the author's records that were
/// still current in its index. Every older epoch of the author is replaced: refused and never
/// served again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseInfo {
    pub replaced_epoch: u64,
    /// One past the last sequence the author signed in `replaced_epoch`. Reserved: signed and
    /// stored, but nothing reads it yet; it stays so the signed bytes do not change.
    pub final_seq: u64,
    /// How many records the base holds, from sequence 1; they may span several batches.
    pub records: u64,
}

/// The first batch of a base as the wire and the store carry it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseChunk {
    pub batch: SignedBatch,
    pub base: BaseInfo,
}

impl BaseChunk {
    /// `None` for a batch that is not the first of a base.
    pub fn of(batch: &SignedBatch) -> Option<BaseChunk> {
        let base = batch.base?;
        Some(BaseChunk {
            batch: SignedBatch {
                base: None,
                ..batch.clone()
            },
            base,
        })
    }

    pub fn into_batch(self) -> SignedBatch {
        SignedBatch {
            base: Some(self.base),
            ..self.batch
        }
    }
}

fn refuse_base<S: serde::Serializer>(base: &Option<BaseInfo>, s: S) -> Result<S::Ok, S::Error> {
    match base {
        None => s.serialize_unit(),
        Some(_) => Err(serde::ser::Error::custom(
            "the first batch of a base is encoded as a BaseChunk",
        )),
    }
}

/// The signed bytes: postcard of these fields, crypto values as their raw bytes.
#[derive(Serialize)]
struct BatchMessage<'a> {
    /// The cluster ID: the genesis root fingerprint, which a root rotation does not change.
    cluster_id: &'a [u8],
    author: &'a [u8],
    author_key_alg: u16,
    author_key: &'a [u8],
    folder: &'a str,
    epoch: u64,
    first_seq: u64,
    records: &'a [FileRecord],
}

impl SignedBatch {
    pub fn sign(
        key: &SigningKey,
        cluster_id: &Fingerprint,
        folder: String,
        epoch: u64,
        first_seq: u64,
        records: Vec<FileRecord>,
    ) -> Result<SignedBatch, BatchError> {
        Self::sign_with(key, cluster_id, folder, epoch, first_seq, records, None)
    }

    /// Signs the first batch of a base, in epoch `base.replaced_epoch + 1` from sequence 1.
    pub fn sign_base(
        key: &SigningKey,
        cluster_id: &Fingerprint,
        folder: String,
        records: Vec<FileRecord>,
        base: BaseInfo,
    ) -> Result<SignedBatch, BatchError> {
        let epoch = base
            .replaced_epoch
            .checked_add(1)
            .ok_or(BatchError::MisplacedBase)?;
        Self::sign_with(key, cluster_id, folder, epoch, 1, records, Some(base))
    }

    fn sign_with(
        key: &SigningKey,
        cluster_id: &Fingerprint,
        folder: String,
        epoch: u64,
        first_seq: u64,
        records: Vec<FileRecord>,
        base: Option<BaseInfo>,
    ) -> Result<SignedBatch, BatchError> {
        let author_key = key.public();
        let author = author_key.fingerprint();
        let unsigned = Signature::from_bytes(author_key.alg(), Vec::new());
        let mut batch = SignedBatch {
            author,
            author_key,
            folder,
            epoch,
            first_seq,
            records,
            signature: unsigned,
            base,
        };
        batch.check_shape()?;
        let (domain, message) = batch.message(cluster_id)?;
        batch.signature = key.sign(domain, &message).map_err(BatchError::Crypto)?;
        Ok(batch)
    }

    /// Checks that the key belongs to the author and signed these records for this cluster.
    /// Whether the author is a member and may write the folder is the authorizer's check.
    pub fn verify(&self, cluster_id: &Fingerprint) -> Result<(), BatchError> {
        if self.author_key.fingerprint() != self.author {
            return Err(BatchError::AuthorMismatch);
        }
        self.check_shape()?;
        let (domain, message) = self.message(cluster_id)?;
        verify(&self.author_key, domain, &message, &self.signature).map_err(BatchError::Crypto)
    }

    fn check_shape(&self) -> Result<(), BatchError> {
        check_records(self.first_seq, &self.records)?;
        if let Some(base) = &self.base {
            let count = u64::try_from(self.records.len()).unwrap_or(u64::MAX);
            let placed = self.first_seq == 1
                && base.replaced_epoch.checked_add(1) == Some(self.epoch)
                && count <= base.records;
            if !placed {
                return Err(BatchError::MisplacedBase);
            }
        }
        Ok(())
    }

    fn message(&self, cluster_id: &Fingerprint) -> Result<(&'static str, Vec<u8>), BatchError> {
        let batch = BatchMessage::new(
            cluster_id,
            &self.author,
            &self.author_key,
            &self.folder,
            self.epoch,
            self.first_seq,
            &self.records,
        );
        let encoded = match &self.base {
            None => (BATCH_DOMAIN, postcard::to_allocvec(&batch)),
            Some(base) => (BASE_DOMAIN, postcard::to_allocvec(&(batch, base))),
        };
        Ok((encoded.0, encoded.1.map_err(BatchError::Encode)?))
    }
}

impl<'a> BatchMessage<'a> {
    fn new(
        cluster_id: &'a Fingerprint,
        author: &'a Fingerprint,
        author_key: &'a PublicKey,
        folder: &'a str,
        epoch: u64,
        first_seq: u64,
        records: &'a [FileRecord],
    ) -> BatchMessage<'a> {
        BatchMessage {
            cluster_id: cluster_id.as_bytes(),
            author: author.as_bytes(),
            author_key_alg: author_key.alg().id(),
            author_key: author_key.as_bytes(),
            folder,
            epoch,
            first_seq,
            records,
        }
    }
}

fn check_records(first_seq: u64, records: &[FileRecord]) -> Result<(), BatchError> {
    if records.len() > MAX_BATCH_RECORDS {
        return Err(BatchError::TooManyRecords(records.len()));
    }
    for (index, record) in records.iter().enumerate() {
        let expected = u64::try_from(index)
            .ok()
            .and_then(|offset| first_seq.checked_add(offset))
            .ok_or(BatchError::SequenceOverflow { index })?;
        if record.sequence != expected {
            return Err(BatchError::SequenceGap {
                index,
                expected,
                actual: record.sequence,
            });
        }
    }
    Ok(())
}
