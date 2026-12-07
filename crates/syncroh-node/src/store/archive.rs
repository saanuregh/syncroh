// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log entries and batches that a snapshot or a compaction replaced (decision 14), kept until
//! the next store format step or `syncroh store vacuum`. Rows keep the key and value of the
//! table they came from, so moving one back needs no conversion.

use redb::{ReadableTableMetadata, TableDefinition, WriteTransaction};
use syncroh_core::crypto::FINGERPRINT_LEN;

use super::StoreError;

pub(super) const LOG_ARCHIVE_NAME: &str = "log_archive";
/// As `log_entries`: log entry hash to the envelope of `Entry::to_bytes`.
pub(super) const LOG_ARCHIVE: TableDefinition<&[u8; FINGERPRINT_LEN], &[u8]> =
    TableDefinition::new(LOG_ARCHIVE_NAME);

pub(super) const BATCH_ARCHIVE_NAME: &str = "batch_archive";
/// As `batches`: (folder, author, epoch, first sequence) to the envelope of a `SignedBatch`.
pub(super) const BATCH_ARCHIVE: TableDefinition<(&str, &[u8; FINGERPRINT_LEN], u64, u64), &[u8]> =
    TableDefinition::new(BATCH_ARCHIVE_NAME);

/// Empties both archives; returns how many rows they held.
pub(super) fn vacuum(txn: &WriteTransaction) -> Result<u64, StoreError> {
    let mut log = txn.open_table(LOG_ARCHIVE)?;
    let mut removed = log.len()?;
    log.retain(|_, _| false)?;
    let mut batches = txn.open_table(BATCH_ARCHIVE)?;
    removed += batches.len()?;
    batches.retain(|_, _| false)?;
    Ok(removed)
}
