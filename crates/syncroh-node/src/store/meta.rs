// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `meta` table: format version, device epoch, store id and the device record.

use std::time::{SystemTime, UNIX_EPOCH};

use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};

use super::StoreError;
use super::envelope::{decode, encode};

pub(super) const META_NAME: &str = "meta";
/// `format_version` (4 bytes, big-endian, never enveloped: it decides how everything else is
/// read), `epoch` and `store_id`.
pub(super) const META: TableDefinition<&str, &[u8]> = TableDefinition::new(META_NAME);

const FORMAT_VERSION_KEY: &str = "format_version";
const EPOCH_KEY: &str = "epoch";
pub(super) const STORE_ID_KEY: &str = "store_id";
/// What the node records at the device's first start (decision 37); its type is the caller's.
pub(super) const DEVICE_RECORD_KEY: &str = "device_record";
/// Whether the user paused syncing on this device; missing means no.
pub(super) const PAUSED_KEY: &str = "paused";

/// The version in an open meta table.
pub(super) fn version_in(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<u32, StoreError> {
    let value = meta
        .get(FORMAT_VERSION_KEY)?
        .ok_or(StoreError::Corrupt("meta has no format version"))?;
    let bytes: [u8; 4] = value
        .value()
        .try_into()
        .map_err(|_| StoreError::Corrupt("the format version is not 4 bytes"))?;
    match u32::from_be_bytes(bytes) {
        0 => Err(StoreError::Corrupt("format version 0")),
        version => Ok(version),
    }
}

/// `None` for a file without the meta table, which is a new store.
pub(super) fn read_version(txn: &ReadTransaction) -> Result<Option<u32>, StoreError> {
    match txn.open_table(META) {
        Ok(meta) => version_in(&meta).map(Some),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn set_version(txn: &WriteTransaction, version: u32) -> Result<(), StoreError> {
    let mut meta = txn.open_table(META)?;
    meta.insert(FORMAT_VERSION_KEY, version.to_be_bytes().as_slice())?;
    Ok(())
}

pub(super) fn read<T: serde::de::DeserializeOwned>(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<T, StoreError> {
    let value = meta
        .get(key)?
        .ok_or(StoreError::Corrupt("meta is missing a key"))?;
    decode(META_NAME, value.value())
}

/// `None` when the key is not set.
pub(super) fn read_optional<T: serde::de::DeserializeOwned>(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Option<T>, StoreError> {
    match meta.get(key)? {
        Some(value) => decode(META_NAME, value.value()).map(Some),
        None => Ok(None),
    }
}

pub(super) fn write<T: serde::Serialize>(
    txn: &WriteTransaction,
    key: &str,
    value: &T,
) -> Result<(), StoreError> {
    let mut meta = txn.open_table(META)?;
    meta.insert(key, encode(value)?.as_slice())?;
    Ok(())
}

pub(super) fn epoch(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<u64, StoreError> {
    read(meta, EPOCH_KEY)
}

/// Stores and returns `max(stored + 1, unix milliseconds, past + 1)`; a new store has no
/// stored epoch and starts at `max(1, unix milliseconds, past + 1)`.
pub(super) fn bump_epoch(txn: &WriteTransaction, past: u64) -> Result<u64, StoreError> {
    let mut meta = txn.open_table(META)?;
    let stored = match meta.get(EPOCH_KEY)? {
        Some(value) => decode(META_NAME, value.value())?,
        None => 0,
    };
    let next = next_epoch(stored, past);
    meta.insert(EPOCH_KEY, encode(&next)?.as_slice())?;
    Ok(next)
}

/// Decision 30 seeds counters with `max(counter + 1, unix time)`; milliseconds, so a file
/// recreated within the second after a bump still starts past it.
fn next_epoch(stored: u64, past: u64) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        });
    stored
        .saturating_add(1)
        .max(now)
        .max(past.saturating_add(1))
}
