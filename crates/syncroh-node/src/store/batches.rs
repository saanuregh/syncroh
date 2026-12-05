// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed batches keyed by (folder, author, epoch, first sequence), for serving
//! `RequestBatches`.

use std::ops::Bound;

use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};
use syncroh_core::index::SignedBatch;

use super::StoreError;
use super::envelope::{decode, encode};

pub(super) const BATCHES_NAME: &str = "batches";
pub(super) const BATCHES: TableDefinition<(&str, &[u8; FINGERPRINT_LEN], u64, u64), &[u8]> =
    TableDefinition::new(BATCHES_NAME);

/// What [`put`] did with a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchOutcome {
    /// Stored.
    New,
    /// The same author, epoch, first sequence and records were already stored; kept as is.
    Same,
    /// Another batch of the author and epoch already holds one of its sequences; nothing was
    /// stored. Honest authors never sign two batches over one sequence, so this is a cloned
    /// identity or a lost write-ahead save.
    Conflict,
}

/// Keeps a (folder, author, epoch) free of overlapping batches, so every sequence has one
/// batch and [`from`] finds it.
pub(super) fn put(txn: &WriteTransaction, batch: &SignedBatch) -> Result<BatchOutcome, StoreError> {
    let mut table = txn.open_table(BATCHES)?;
    if let Some(outcome) = existing(&table, batch)? {
        return Ok(outcome);
    }
    let key = (
        batch.folder.as_str(),
        batch.author.as_bytes(),
        batch.epoch,
        batch.first_seq,
    );
    table.insert(key, encode(batch)?.as_slice())?;
    Ok(BatchOutcome::New)
}

/// `Same` or `Conflict` when a stored batch of the author and epoch holds one of the batch's
/// sequences; `None` when it is new.
fn existing(
    table: &impl ReadableTable<(&'static str, &'static [u8; FINGERPRINT_LEN], u64, u64), &'static [u8]>,
    batch: &SignedBatch,
) -> Result<Option<BatchOutcome>, StoreError> {
    let (folder, author, epoch) = (batch.folder.as_str(), batch.author.as_bytes(), batch.epoch);
    let key = (folder, author, epoch, batch.first_seq);
    let before = table
        .range((folder, author, epoch, 0)..=key)?
        .next_back()
        .transpose()?;
    if let Some((_, value)) = before {
        let stored: SignedBatch = decode(BATCHES_NAME, value.value())?;
        if stored.first_seq == batch.first_seq {
            return Ok(Some(if stored.records == batch.records {
                BatchOutcome::Same
            } else {
                BatchOutcome::Conflict
            }));
        }
        if end_of(&stored) > u128::from(batch.first_seq) {
            return Ok(Some(BatchOutcome::Conflict));
        }
    }
    let after = table
        .range((
            Bound::Excluded(key),
            Bound::Included((folder, author, epoch, u64::MAX)),
        ))?
        .next()
        .transpose()?;
    match after {
        Some((stored_key, _)) if u128::from(stored_key.value().3) < end_of(batch) => {
            Ok(Some(BatchOutcome::Conflict))
        }
        _ => Ok(None),
    }
}

/// One past the batch's last sequence.
fn end_of(batch: &SignedBatch) -> u128 {
    u128::from(batch.first_seq) + batch.records.len() as u128
}

pub(super) fn remove_folder(txn: &WriteTransaction, folder: &str) -> Result<(), StoreError> {
    let mut table = txn.open_table(BATCHES)?;
    let low = (folder, &[0; FINGERPRINT_LEN], 0, 0);
    let high = (folder, &[0xff; FINGERPRINT_LEN], u64::MAX, u64::MAX);
    table.retain_in(low..=high, |_, _| false)?;
    Ok(())
}

pub(super) fn from(
    txn: &ReadTransaction,
    folder: &str,
    author: &Fingerprint,
    epoch: u64,
    seq: u64,
    limit: usize,
) -> Result<Vec<SignedBatch>, StoreError> {
    let table = txn.open_table(BATCHES)?;
    let author = author.as_bytes();
    let mut batches = Vec::new();
    if limit == 0 {
        return Ok(batches);
    }
    let covering = table
        .range((folder, author, epoch, 0)..=(folder, author, epoch, seq))?
        .next_back();
    if let Some(row) = covering {
        let batch: SignedBatch = decode(BATCHES_NAME, row?.1.value())?;
        if end_of(&batch) > u128::from(seq) {
            batches.push(batch);
        }
    }
    let later = (
        Bound::Excluded((folder, author, epoch, seq)),
        Bound::Included((folder, author, epoch, u64::MAX)),
    );
    for row in table.range(later)? {
        if batches.len() >= limit {
            break;
        }
        batches.push(decode(BATCHES_NAME, row?.1.value())?);
    }
    Ok(batches)
}

/// Seeks from one (author, epoch) to the next, so the cost grows with the number of pairs, not
/// the number of batches.
pub(super) fn epochs(
    txn: &ReadTransaction,
    folder: &str,
) -> Result<Vec<(Fingerprint, u64)>, StoreError> {
    let table = txn.open_table(BATCHES)?;
    let mut pairs = Vec::new();
    let mut after: Option<([u8; FINGERPRINT_LEN], u64)> = None;
    loop {
        let row = match &after {
            None => table.range((folder, &[0; FINGERPRINT_LEN], 0, 0)..)?.next(),
            Some((author, epoch)) => table
                .range((
                    Bound::Excluded((folder, author, *epoch, u64::MAX)),
                    Bound::Unbounded,
                ))?
                .next(),
        };
        let Some(row) = row else {
            break;
        };
        let (key, _) = row?;
        let (row_folder, author, epoch, _) = key.value();
        if row_folder != folder {
            break;
        }
        pairs.push((Fingerprint::from_bytes(*author), epoch));
        after = Some((*author, epoch));
    }
    Ok(pairs)
}
