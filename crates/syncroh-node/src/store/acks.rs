// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed acknowledgements (M2 decision 3), added by store format version 2: the highest
//! acknowledged sequence per (folder, acker, author, author epoch) in `acks`, and per
//! (folder, acker) its index epoch, when it was last heard, and its latest acknowledgement,
//! which is what this device passes on, in `ackers`. Only acknowledgements that passed
//! `SignedAck::check` are stored.

use redb::{ReadTransaction, ReadableTable, TableDefinition, TableError, WriteTransaction};
use serde::{Deserialize, Serialize};
use syncroh_core::ack::{AckedProgress, SignedAck};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};

use super::StoreError;
use super::envelope::{decode, encode};

/// (folder, acker, author, author epoch).
type AckKey = (
    &'static str,
    &'static [u8; FINGERPRINT_LEN],
    &'static [u8; FINGERPRINT_LEN],
    u64,
);
const ACKS_NAME: &str = "acks";
/// [`AckKey`] to the envelope of an [`AckValue`].
pub(super) const ACKS: TableDefinition<AckKey, &[u8]> = TableDefinition::new(ACKS_NAME);

const ACKERS_NAME: &str = "ackers";
/// (folder, acker) to the envelope of an [`AckerRow`].
pub(super) const ACKERS: TableDefinition<(&str, &[u8; FINGERPRINT_LEN]), &[u8]> =
    TableDefinition::new(ACKERS_NAME);

#[derive(Serialize, Deserialize)]
struct AckValue {
    acker_epoch: u64,
    next_seq: u64,
}

#[derive(Serialize, Deserialize)]
struct AckerRow {
    acker_epoch: u64,
    heard_s: u64,
    latest: SignedAck,
}

/// What this device holds of one acker's acknowledgements of a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAck {
    pub acker: Fingerprint,
    pub acker_epoch: u64,
    /// The newest signing time heard, capped at the receiver's clock when stored.
    pub heard_s: u64,
    /// The highest sequence acknowledged per author and epoch, sorted.
    pub progress: Vec<AckedProgress>,
    /// The latest-signed acknowledgement stored, which new sessions are offered.
    pub latest: SignedAck,
}

/// Stores the maxima `ack` raises, for authors `is_device` accepts (the spec's devices), so a
/// member cannot make its peers keep rows for made-up authors. An older acker epoch than the
/// stored one is ignored; a newer one replaces every row of the acker. Returns whether the
/// acknowledgement is new: it raised a stored sequence or the epoch, or was signed after the
/// stored latest one. Only then is it worth passing on, and only a later-signed one becomes
/// the latest, which new sessions are offered. The heard time is the signing time capped at
/// `now_s`, so a clock ahead cannot keep a member present; it takes no part in deciding what
/// is new, or an acknowledgement from ahead would be new again every second.
pub(super) fn put(
    txn: &WriteTransaction,
    ack: &SignedAck,
    now_s: u64,
    is_device: impl Fn(&Fingerprint) -> bool,
) -> Result<bool, StoreError> {
    let folder = ack.folder.as_str();
    let acker = ack.acker.as_bytes();
    let mut ackers = txn.open_table(ACKERS)?;
    let stored: Option<AckerRow> = match ackers.get((folder, acker))? {
        Some(bytes) => Some(decode(ACKERS_NAME, bytes.value())?),
        None => None,
    };
    let mut acks = txn.open_table(ACKS)?;
    let stored = match stored {
        Some(row) if row.acker_epoch > ack.acker_epoch => return Ok(false),
        Some(row) if row.acker_epoch == ack.acker_epoch => Some(row),
        Some(_) => {
            remove_acker(&mut acks, folder, acker)?;
            None
        }
        None => None,
    };
    let mut raised = false;
    for entry in ack.progress.iter().filter(|entry| is_device(&entry.author)) {
        let key = (folder, acker, entry.author.as_bytes(), entry.epoch);
        let higher = match acks.get(key)? {
            Some(bytes) => decode::<AckValue>(ACKS_NAME, bytes.value())?.next_seq < entry.next_seq,
            None => true,
        };
        if higher {
            let value = AckValue {
                acker_epoch: ack.acker_epoch,
                next_seq: entry.next_seq,
            };
            acks.insert(key, encode(&value)?.as_slice())?;
            raised = true;
        }
    }
    let heard_s = ack.issued_s.min(now_s);
    let row = match stored {
        None => AckerRow {
            acker_epoch: ack.acker_epoch,
            heard_s,
            latest: ack.clone(),
        },
        Some(row) => {
            if !raised && ack.issued_s <= row.latest.issued_s {
                return Ok(false);
            }
            if ack.issued_s < row.latest.issued_s {
                // Older, but it raised a sequence, which the rows above now hold.
                return Ok(true);
            }
            AckerRow {
                heard_s: row.heard_s.max(heard_s),
                latest: ack.clone(),
                ..row
            }
        }
    };
    ackers.insert((folder, acker), encode(&row)?.as_slice())?;
    Ok(true)
}

/// Every acker's stored acknowledgements of `folder`, by acker.
pub(super) fn folder(txn: &ReadTransaction, folder: &str) -> Result<Vec<StoredAck>, StoreError> {
    let (ackers, acks) = match (txn.open_table(ACKERS), txn.open_table(ACKS)) {
        (Ok(ackers), Ok(acks)) => (ackers, acks),
        (Err(TableError::TableDoesNotExist(_)), _) | (_, Err(TableError::TableDoesNotExist(_))) => {
            return Ok(Vec::new());
        }
        (Err(error), _) | (_, Err(error)) => return Err(error.into()),
    };
    let start: (&str, &[u8; FINGERPRINT_LEN]) = (folder, &[0; FINGERPRINT_LEN]);
    let mut out = Vec::new();
    for row in ackers.range(start..)? {
        let (key, value) = row?;
        let (row_folder, acker) = key.value();
        if row_folder != folder {
            break;
        }
        let row: AckerRow = decode(ACKERS_NAME, value.value())?;
        let low = (folder, acker, &[0; FINGERPRINT_LEN], 0);
        let high = (folder, acker, &[0xff; FINGERPRINT_LEN], u64::MAX);
        let mut progress = Vec::new();
        for entry in acks.range(low..=high)? {
            let (key, value) = entry?;
            let (_, _, author, epoch) = key.value();
            let value: AckValue = decode(ACKS_NAME, value.value())?;
            progress.push(AckedProgress {
                author: Fingerprint::from_bytes(*author),
                epoch,
                next_seq: value.next_seq,
            });
        }
        out.push(StoredAck {
            acker: Fingerprint::from_bytes(*acker),
            acker_epoch: row.acker_epoch,
            heard_s: row.heard_s,
            progress,
            latest: row.latest,
        });
    }
    Ok(out)
}

/// Removes the rows of every acker of every folder that `keep` refuses; returns how many
/// ackers went.
pub(super) fn retain(
    txn: &WriteTransaction,
    keep: impl Fn(&str, &Fingerprint) -> bool,
) -> Result<usize, StoreError> {
    let mut ackers = txn.open_table(ACKERS)?;
    let mut gone = Vec::new();
    for row in ackers.iter()? {
        let (key, _) = row?;
        let (folder, acker) = key.value();
        if !keep(folder, &Fingerprint::from_bytes(*acker)) {
            gone.push((folder.to_owned(), *acker));
        }
    }
    let mut acks = txn.open_table(ACKS)?;
    for (folder, acker) in &gone {
        ackers.remove((folder.as_str(), acker))?;
        remove_acker(&mut acks, folder, acker)?;
    }
    Ok(gone.len())
}

/// Removes every acknowledgement of `folder`. Does nothing in a store without the tables.
pub(super) fn remove_folder(txn: &WriteTransaction, folder: &str) -> Result<(), StoreError> {
    if super::table_exists(txn, ACKS_NAME)? {
        retain(txn, |row_folder, _| row_folder != folder)?;
    }
    Ok(())
}

fn remove_acker(
    acks: &mut redb::Table<AckKey, &[u8]>,
    folder: &str,
    acker: &[u8; FINGERPRINT_LEN],
) -> Result<(), StoreError> {
    let low = (folder, acker, &[0; FINGERPRINT_LEN], 0);
    let high = (folder, acker, &[0xff; FINGERPRINT_LEN], u64::MAX);
    let keys: Vec<([u8; FINGERPRINT_LEN], u64)> = acks
        .range(low..=high)?
        .map(|row| row.map(|(key, _)| (*key.value().2, key.value().3)))
        .collect::<Result<_, _>>()?;
    for (author, epoch) in keys {
        acks.remove((folder, acker, &author, epoch))?;
    }
    Ok(())
}
