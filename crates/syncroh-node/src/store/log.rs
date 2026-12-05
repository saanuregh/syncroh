// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Membership log entries keyed by hash, with their arrival order. An entry is stored only
//! after its parents, so arrival order is a valid order for `Log::verify_from_root`.

use redb::{
    ReadTransaction, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction,
};
use syncroh_core::crypto::FINGERPRINT_LEN;
use syncroh_core::log::{Entry, EntryBody, LogHash};

use super::StoreError;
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
    match &entry.body {
        EntryBody::Genesis { .. } => {
            if entry.parent != LogHash::ZERO || !entries.is_empty()? {
                return Err(StoreError::LogGenesisNotFirst);
            }
        }
        body => {
            let mut parents = vec![entry.parent];
            if let EntryBody::Merge { other_parent, .. } = body {
                parents.push(*other_parent);
            }
            for parent in parents {
                if entries.get(parent.as_bytes())?.is_none() {
                    return Err(StoreError::LogParentMissing(parent));
                }
            }
        }
    }
    entries.insert(hash.as_bytes(), bytes.as_slice())?;
    let mut order = txn.open_table(LOG_ORDER)?;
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
        let hash: [u8; FINGERPRINT_LEN] = unwrap(LOG_ORDER_NAME, row?.1.value())?
            .try_into()
            .map_err(|_| StoreError::Corrupt("log order holds a malformed hash"))?;
        let bytes = entries
            .get(&hash)?
            .ok_or(StoreError::Corrupt("log order names a missing entry"))?;
        out.push(Entry::from_bytes(unwrap(LOG_ENTRIES_NAME, bytes.value())?)?);
    }
    Ok(out)
}
