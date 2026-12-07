// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed batches keyed by (folder, author, epoch, first sequence), for serving
//! `RequestBatches`. The first batch of a base (M2 decision 2) is stored like any batch, and
//! its `BaseInfo` under the same key in `batch_bases` (store format 2), so every batch keeps
//! its M1 bytes. Storing a base archives the author's replaced epochs, and their batches are
//! refused from then on.

use std::ops::Bound;

use redb::{ReadTransaction, ReadableTable, TableDefinition, TableError, WriteTransaction};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};
use syncroh_core::index::{BaseInfo, SignedBatch};

use super::StoreError;
use super::archive::BATCH_ARCHIVE;
use super::envelope::{decode, encode};

type BatchKey = (&'static str, &'static [u8; FINGERPRINT_LEN], u64, u64);

pub(super) const BATCHES_NAME: &str = "batches";
pub(super) const BATCHES: TableDefinition<BatchKey, &[u8]> = TableDefinition::new(BATCHES_NAME);

pub(super) const BATCH_BASES_NAME: &str = "batch_bases";
/// The key of a base's first batch in `batches` to the envelope of its `BaseInfo`.
pub(super) const BATCH_BASES: TableDefinition<BatchKey, &[u8]> =
    TableDefinition::new(BATCH_BASES_NAME);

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
    /// A base of the author replaced the batch's epoch; nothing was stored.
    Replaced,
}

/// Keeps a (folder, author, epoch) free of overlapping batches, so every sequence has one
/// batch and [`from`] finds it. `bases_table` is whether `batch_bases` may exist; without it
/// no base replaced anything.
pub(super) fn put(
    txn: &WriteTransaction,
    batch: &SignedBatch,
    bases_table: bool,
) -> Result<BatchOutcome, StoreError> {
    let (folder, author) = (batch.folder.as_str(), batch.author.as_bytes());
    let replaced = if bases_table {
        replaced_through(txn, folder, author)?
    } else {
        None
    };
    if replaced.is_some_and(|replaced| batch.epoch <= replaced) {
        return Ok(BatchOutcome::Replaced);
    }
    let mut table = txn.open_table(BATCHES)?;
    if let Some(outcome) = existing(&table, batch)? {
        return Ok(outcome);
    }
    let key = (folder, author, batch.epoch, batch.first_seq);
    let plain = SignedBatch {
        base: None,
        ..batch.clone()
    };
    table.insert(key, encode(&plain)?.as_slice())?;
    drop(table);
    if let Some(base) = &batch.base {
        txn.open_table(BATCH_BASES)?
            .insert(key, encode(base)?.as_slice())?;
        archive_through(txn, folder, author, base.replaced_epoch)?;
    }
    Ok(BatchOutcome::New)
}

/// The newest epoch of `author` a stored base replaced.
fn replaced_through(
    txn: &WriteTransaction,
    folder: &str,
    author: &[u8; FINGERPRINT_LEN],
) -> Result<Option<u64>, StoreError> {
    let table = txn.open_table(BATCH_BASES)?;
    let newest = table
        .range((folder, author, 0, 0)..=(folder, author, u64::MAX, u64::MAX))?
        .next_back()
        .transpose()?;
    newest
        .map(|(_, value)| decode::<BaseInfo>(BATCH_BASES_NAME, value.value()))
        .transpose()
        .map(|base| base.map(|base| base.replaced_epoch))
}

/// Moves the author's batches of epochs up to `through` to the archive, where nothing serves
/// them, and drops the base markers among them.
fn archive_through(
    txn: &WriteTransaction,
    folder: &str,
    author: &[u8; FINGERPRINT_LEN],
    through: u64,
) -> Result<(), StoreError> {
    let range = (folder, author, 0, 0)..=(folder, author, through, u64::MAX);
    let mut batches = txn.open_table(BATCHES)?;
    let mut archive = txn.open_table(BATCH_ARCHIVE)?;
    let mut moved = Vec::new();
    for row in batches.range(range.clone())? {
        let (key, value) = row?;
        let (_, _, epoch, first_seq) = key.value();
        moved.push((epoch, first_seq, value.value().to_vec()));
    }
    for (epoch, first_seq, value) in moved {
        archive.insert((folder, author, epoch, first_seq), value.as_slice())?;
        batches.remove((folder, author, epoch, first_seq))?;
    }
    txn.open_table(BATCH_BASES)?
        .retain_in(range, |_, _| false)?;
    Ok(())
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
    let low = (folder, &[0; FINGERPRINT_LEN], 0, 0);
    let high = (folder, &[0xff; FINGERPRINT_LEN], u64::MAX, u64::MAX);
    txn.open_table(BATCHES)?
        .retain_in(low..=high, |_, _| false)?;
    if super::table_exists(txn, BATCH_BASES_NAME)? {
        txn.open_table(BATCH_BASES)?
            .retain_in(low..=high, |_, _| false)?;
    }
    Ok(())
}

/// Attaches the stored `BaseInfo` to a base's first batch.
fn with_base(txn: &ReadTransaction, mut batch: SignedBatch) -> Result<SignedBatch, StoreError> {
    if batch.first_seq != 1 {
        return Ok(batch);
    }
    let table = match txn.open_table(BATCH_BASES) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(batch),
        Err(error) => return Err(error.into()),
    };
    let key = (
        batch.folder.as_str(),
        batch.author.as_bytes(),
        batch.epoch,
        batch.first_seq,
    );
    if let Some(value) = table.get(key)? {
        batch.base = Some(decode(BATCH_BASES_NAME, value.value())?);
    }
    Ok(batch)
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
            batches.push(with_base(txn, batch)?);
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
        batches.push(with_base(txn, decode(BATCHES_NAME, row?.1.value())?)?);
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
