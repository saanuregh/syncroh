// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed acknowledgements (M2 decision 3): a device states, per author and epoch of a folder,
//! up to which sequence the records it received are committed to its index
//! (`Planner::committed_progress`). Any device may relay them, like batches (decision 51),
//! so the signature binds the acker, its own index epoch and the time it signed.

use serde::{Deserialize, Serialize};

use crate::crypto::{CryptoError, Fingerprint, PublicKey, Signature, SigningKey, verify};
use crate::spec::EffectiveSpec;
use crate::wire;

/// The most (author, epoch) entries one acknowledgement carries.
pub const MAX_ACK_PROGRESS: usize = 4096;
const ACK_DOMAIN: &str = "index-ack";

/// Records of `author` in `epoch` below `next_seq` are committed to the acker's index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AckedProgress {
    #[serde(with = "wire::fingerprint")]
    pub author: Fingerprint,
    pub epoch: u64,
    pub next_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAck {
    /// The genesis root fingerprint, as batches sign it.
    #[serde(with = "wire::fingerprint")]
    pub cluster_id: Fingerprint,
    pub folder: String,
    #[serde(with = "wire::fingerprint")]
    pub acker: Fingerprint,
    /// The spec holds only fingerprints, and a relayed acknowledgement may come from a device
    /// this one never met.
    #[serde(with = "wire::public_key")]
    pub acker_key: PublicKey,
    /// The acker's index epoch: a newer one replaces everything its older epochs stated.
    pub acker_epoch: u64,
    /// Unix seconds when the acker signed, so a replayed copy cannot pass for a newer one.
    pub issued_s: u64,
    /// Sorted by author and epoch, at most one entry each.
    pub progress: Vec<AckedProgress>,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
}

#[derive(Debug, thiserror::Error)]
pub enum AckError {
    #[error("the acknowledgement is for another cluster")]
    WrongCluster,
    #[error("the acknowledgement's public key does not match its acker")]
    AckerMismatch,
    #[error("the acknowledgement lists {0} entries, over the limit of {MAX_ACK_PROGRESS}")]
    TooLong(usize),
    #[error("the acknowledgement's entries are not sorted by author and epoch, or repeat one")]
    Unsorted,
    #[error("the acker is not a member of the folder")]
    NotMember,
    #[error("encoding the acknowledgement failed")]
    Encode(#[source] postcard::Error),
    #[error("acknowledgement signature")]
    Crypto(#[source] CryptoError),
}

/// The signed bytes: postcard of these fields, crypto values as their raw bytes.
#[derive(Serialize)]
struct AckMessage<'a> {
    cluster_id: &'a [u8],
    folder: &'a str,
    acker: &'a [u8],
    acker_key_alg: u16,
    acker_key: &'a [u8],
    acker_epoch: u64,
    issued_s: u64,
    progress: &'a [AckedProgress],
}

impl SignedAck {
    /// Signs `progress`, which is sorted here.
    pub fn sign(
        key: &SigningKey,
        cluster_id: &Fingerprint,
        folder: String,
        acker_epoch: u64,
        issued_s: u64,
        mut progress: Vec<AckedProgress>,
    ) -> Result<SignedAck, AckError> {
        progress.sort();
        let acker_key = key.public();
        let alg = acker_key.alg();
        let mut ack = SignedAck {
            cluster_id: *cluster_id,
            folder,
            acker: acker_key.fingerprint(),
            acker_key,
            acker_epoch,
            issued_s,
            progress,
            signature: Signature::from_bytes(alg, Vec::new()),
        };
        ack.check_shape()?;
        ack.signature = key
            .sign(ACK_DOMAIN, &ack.message()?)
            .map_err(AckError::Crypto)?;
        Ok(ack)
    }

    /// Checks that the acknowledgement is for this cluster, well formed, and signed by the key
    /// of its acker. Whether the acker may acknowledge the folder is [`SignedAck::check`].
    pub fn verify(&self, cluster_id: &Fingerprint) -> Result<(), AckError> {
        if self.cluster_id != *cluster_id {
            return Err(AckError::WrongCluster);
        }
        if self.acker_key.fingerprint() != self.acker {
            return Err(AckError::AckerMismatch);
        }
        self.check_shape()?;
        verify(
            &self.acker_key,
            ACK_DOMAIN,
            &self.message()?,
            &self.signature,
        )
        .map_err(AckError::Crypto)
    }

    /// [`SignedAck::verify`], and the acker is a device of `spec` and a member of the folder:
    /// acknowledgements of non-members and removed devices are ignored.
    pub fn check(&self, cluster_id: &Fingerprint, spec: &EffectiveSpec) -> Result<(), AckError> {
        let member = spec.devices.contains_key(&self.acker)
            && spec
                .folders
                .get(&self.folder)
                .is_some_and(|folder| folder.members.contains(&self.acker));
        if !member {
            return Err(AckError::NotMember);
        }
        self.verify(cluster_id)
    }

    fn check_shape(&self) -> Result<(), AckError> {
        if self.progress.len() > MAX_ACK_PROGRESS {
            return Err(AckError::TooLong(self.progress.len()));
        }
        let sorted = self
            .progress
            .windows(2)
            .all(|pair| (pair[0].author, pair[0].epoch) < (pair[1].author, pair[1].epoch));
        if !sorted {
            return Err(AckError::Unsorted);
        }
        Ok(())
    }

    fn message(&self) -> Result<Vec<u8>, AckError> {
        postcard::to_allocvec(&AckMessage {
            cluster_id: self.cluster_id.as_bytes(),
            folder: &self.folder,
            acker: self.acker.as_bytes(),
            acker_key_alg: self.acker_key.alg().id(),
            acker_key: self.acker_key.as_bytes(),
            acker_epoch: self.acker_epoch,
            issued_s: self.issued_s,
            progress: &self.progress,
        })
        .map_err(AckError::Encode)
    }
}
