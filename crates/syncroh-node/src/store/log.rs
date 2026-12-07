// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Membership log entries keyed by hash, with their arrival order. An entry is stored only
//! after its parents, so arrival order is a valid order for `Log::verify_from_root`. A log
//! that starts from a snapshot also holds late entries and merges whose parents it pruned or
//! never held; a snapshot replaces the entries before it, which move to `log_archive`.

use std::collections::BTreeSet;

use redb::{
    ReadTransaction, ReadableTable, ReadableTableMetadata, Table, TableDefinition, WriteTransaction,
};
use syncroh_core::crypto::FINGERPRINT_LEN;
use syncroh_core::log::{Entry, EntryBody, LogHash};

use super::StoreError;
use super::archive::LOG_ARCHIVE;
use super::envelope::{unwrap, wrap};

pub(super) const LOG_ENTRIES_NAME: &str = "log_entries";
/// Log entry hash to [`Entry::to_bytes`].
pub(super) const LOG_ENTRIES: TableDefinition<&[u8; FINGERPRINT_LEN], &[u8]> =
    TableDefinition::new(LOG_ENTRIES_NAME);
pub(super) const LOG_ORDER_NAME: &str = "log_order";
/// Arrival number to log entry hash.
pub(super) const LOG_ORDER: TableDefinition<u64, &[u8]> = TableDefinition::new(LOG_ORDER_NAME);

pub(super) fn put(txn: &WriteTransaction, entry: &Entry) -> Result<bool, StoreError> {
    let hash = entry.hash()?;
    let bytes = wrap(&entry.to_bytes()?);
    let mut entries = txn.open_table(LOG_ENTRIES)?;
    if entries.get(hash.as_bytes())?.is_some() {
        return Ok(false);
    }
    let mut order = txn.open_table(LOG_ORDER)?;
    match &entry.body {
        EntryBody::Genesis { .. } => {
            if entry.parent != LogHash::ZERO || !entries.is_empty()? {
                return Err(StoreError::LogGenesisNotFirst);
            }
        }
        EntryBody::Snapshot { .. } if entries.is_empty()? => {}
        body => {
            let mut parents = vec![entry.parent];
            if let EntryBody::Merge { other_parent, .. } = body {
                parents.push(*other_parent);
            }
            for parent in parents {
                if entries.get(parent.as_bytes())?.is_none()
                    && !starts_from_snapshot(&order, &entries)?
                {
                    return Err(StoreError::LogParentMissing(parent));
                }
            }
        }
    }
    entries.insert(hash.as_bytes(), bytes.as_slice())?;
    let next = match order.last()? {
        Some((arrival, _)) => arrival
            .value()
            .checked_add(1)
            .ok_or(StoreError::Corrupt("log arrival numbers are exhausted"))?,
        None => 0,
    };
    order.insert(next, wrap(hash.as_bytes()).as_slice())?;
    Ok(true)
}

pub(super) fn entries(txn: &ReadTransaction) -> Result<Vec<Entry>, StoreError> {
    let order = txn.open_table(LOG_ORDER)?;
    let entries = txn.open_table(LOG_ENTRIES)?;
    let mut out = Vec::new();
    for row in order.range(..)? {
        let hash = stored_hash(row?.1.value())?;
        let bytes = entries
            .get(&hash)?
            .ok_or(StoreError::Corrupt("log order names a missing entry"))?;
        out.push(Entry::from_bytes(unwrap(LOG_ENTRIES_NAME, bytes.value())?)?);
    }
    Ok(out)
}

/// Whether the stored log starts from a snapshot rather than a genesis entry.
fn starts_from_snapshot(
    order: &Table<u64, &[u8]>,
    entries: &Table<&[u8; FINGERPRINT_LEN], &[u8]>,
) -> Result<bool, StoreError> {
    let Some((_, first)) = order.first()? else {
        return Ok(false);
    };
    let hash = stored_hash(first.value())?;
    let bytes = entries
        .get(&hash)?
        .ok_or(StoreError::Corrupt("log order names a missing entry"))?;
    let entry = Entry::from_bytes(unwrap(LOG_ENTRIES_NAME, bytes.value())?)?;
    Ok(matches!(entry.body, EntryBody::Snapshot { .. }))
}

/// Whether a stored entry has an entry version above `version`, for the format roll-back:
/// an older build cannot decode it.
pub(super) fn holds_entries_above(
    txn: &WriteTransaction,
    version: u32,
) -> Result<bool, StoreError> {
    for row in txn.open_table(LOG_ENTRIES)?.iter()? {
        let entry = Entry::from_bytes(unwrap(LOG_ENTRIES_NAME, row?.1.value())?)?;
        if entry.version > version {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the log in a write transaction starts from a snapshot, for the format roll-back.
pub(super) fn log_starts_from_snapshot(txn: &WriteTransaction) -> Result<bool, StoreError> {
    starts_from_snapshot(&txn.open_table(LOG_ORDER)?, &txn.open_table(LOG_ENTRIES)?)
}

fn stored_hash(wrapped: &[u8]) -> Result<[u8; FINGERPRINT_LEN], StoreError> {
    unwrap(LOG_ORDER_NAME, wrapped)?
        .try_into()
        .map_err(|_| StoreError::Corrupt("log order holds a malformed hash"))
}

/// Makes the stored log `kept`, in that order, after a snapshot: every stored entry not in it,
/// and every entry of `replaced` not in it, moves to `log_archive`. Returns how many entries
/// were archived.
pub(super) fn rebase(
    txn: &WriteTransaction,
    kept: &[Entry],
    replaced: &[Entry],
) -> Result<usize, StoreError> {
    let kept_hashes: BTreeSet<LogHash> = kept.iter().map(Entry::hash).collect::<Result<_, _>>()?;
    let mut entries = txn.open_table(LOG_ENTRIES)?;
    let mut archive = txn.open_table(LOG_ARCHIVE)?;
    let mut moved = BTreeSet::new();
    for row in entries.iter()? {
        let (hash, bytes) = row?;
        let hash = LogHash::from_bytes(*hash.value());
        if !kept_hashes.contains(&hash) {
            archive.insert(hash.as_bytes(), bytes.value())?;
            moved.insert(hash);
        }
    }
    for hash in &moved {
        entries.remove(hash.as_bytes())?;
    }
    for entry in replaced {
        let hash = entry.hash()?;
        if !kept_hashes.contains(&hash) && moved.insert(hash) {
            archive.insert(hash.as_bytes(), wrap(&entry.to_bytes()?).as_slice())?;
        }
    }
    for entry in kept {
        let hash = entry.hash()?;
        if entries.get(hash.as_bytes())?.is_none() {
            entries.insert(hash.as_bytes(), wrap(&entry.to_bytes()?).as_slice())?;
        }
    }
    let mut order = txn.open_table(LOG_ORDER)?;
    order.retain(|_, _| false)?;
    for (arrival, entry) in (0u64..).zip(kept) {
        order.insert(arrival, wrap(entry.hash()?.as_bytes()).as_slice())?;
    }
    Ok(moved.len())
}

/// The hashes of every archived log entry.
pub(super) fn archived_hashes(txn: &ReadTransaction) -> Result<Vec<LogHash>, StoreError> {
    let archive = txn.open_table(LOG_ARCHIVE)?;
    let mut out = Vec::new();
    for row in archive.iter()? {
        out.push(LogHash::from_bytes(*row?.0.value()));
    }
    Ok(out)
}
