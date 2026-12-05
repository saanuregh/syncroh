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
    #[error("record {index} was modified by another device than the batch author")]
    ForeignRecord { index: usize },
    #[error("the batch's public key does not match its author fingerprint")]
    AuthorMismatch,
    #[error("encoding the batch failed")]
    Encode(#[source] postcard::Error),
    #[error("batch signature")]
    Crypto(#[source] CryptoError),
}

/// A device's own records, signed by it so any device may relay them (decision 51). The batch
/// carries the author's public key, because the cluster spec holds only fingerprints and a
/// relayed batch may come from a device this one never connected to.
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
}

/// The signed bytes: postcard of these fields, crypto values as their raw bytes.
#[derive(Serialize)]
struct BatchMessage<'a> {
    cluster_root: &'a [u8],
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
        cluster_root: &Fingerprint,
        folder: String,
        epoch: u64,
        first_seq: u64,
        records: Vec<FileRecord>,
    ) -> Result<SignedBatch, BatchError> {
        let author_key = key.public();
        let author = author_key.fingerprint();
        check_records(&author, first_seq, &records)?;
        let message = BatchMessage::new(
            cluster_root,
            &author,
            &author_key,
            &folder,
            epoch,
            first_seq,
            &records,
        )
        .encode()?;
        let signature = key
            .sign(BATCH_DOMAIN, &message)
            .map_err(BatchError::Crypto)?;
        Ok(SignedBatch {
            author,
            author_key,
            folder,
            epoch,
            first_seq,
            records,
            signature,
        })
    }

    /// Checks that the key belongs to the author and signed these records for this cluster.
    /// Whether the author is a member and may write the folder is the authorizer's check.
    pub fn verify(&self, cluster_root: &Fingerprint) -> Result<(), BatchError> {
        if self.author_key.fingerprint() != self.author {
            return Err(BatchError::AuthorMismatch);
        }
        check_records(&self.author, self.first_seq, &self.records)?;
        let message = BatchMessage::new(
            cluster_root,
            &self.author,
            &self.author_key,
            &self.folder,
            self.epoch,
            self.first_seq,
            &self.records,
        )
        .encode()?;
        verify(&self.author_key, BATCH_DOMAIN, &message, &self.signature)
            .map_err(BatchError::Crypto)
    }
}

impl<'a> BatchMessage<'a> {
    fn new(
        cluster_root: &'a Fingerprint,
        author: &'a Fingerprint,
        author_key: &'a PublicKey,
        folder: &'a str,
        epoch: u64,
        first_seq: u64,
        records: &'a [FileRecord],
    ) -> BatchMessage<'a> {
        BatchMessage {
            cluster_root: cluster_root.as_bytes(),
            author: author.as_bytes(),
            author_key_alg: author_key.alg().id(),
            author_key: author_key.as_bytes(),
            folder,
            epoch,
            first_seq,
            records,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, BatchError> {
        postcard::to_allocvec(self).map_err(BatchError::Encode)
    }
}

fn check_records(
    author: &Fingerprint,
    first_seq: u64,
    records: &[FileRecord],
) -> Result<(), BatchError> {
    if records.len() > MAX_BATCH_RECORDS {
        return Err(BatchError::TooManyRecords(records.len()));
    }
    let author = DeviceShort::of(author);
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
        if record.modified_by != author {
            return Err(BatchError::ForeignRecord { index });
        }
    }
    Ok(())
}
