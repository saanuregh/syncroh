// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A folder's [`PlannerState`] stored as rows, so a save rewrites only the rows that changed:
//! scalars (with the delete guard's pause and window) in `folder_state`, and one row per index
//! entry, unsent record, pending record, issued record, (author, epoch) progress, held local
//! delete, path under the resync rules, refused batch and conflict copy a resolution waits
//! for in the tables below, and a send-only device's out-of-sync records per path in
//! `out_of_sync`, the sequences received but not committed in `folder_uncommitted`, and the
//! history compaction tracks in `folder_bases`, `folder_own_records` and `folder_sources` (all
//! store format 2).

use std::collections::BTreeMap;

use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use syncroh_core::guard::GuardState;
use syncroh_core::index::FileRecord;
use syncroh_core::planner::{ClonedAuthor, PlannerState};

use super::StoreError;
use super::envelope::{decode, encode};

/// Folder name to [`Scalars`].
const FOLDER_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new(FOLDER_STATE_NAME);

/// Rows keyed by (folder, row key); each table is named by its constant below.
pub(super) type RowTable = TableDefinition<'static, (&'static str, &'static [u8]), &'static [u8]>;

/// Row key: the path.
const ENTRIES: &str = "folder_entries";
/// Row key: the path.
const UNSENT: &str = "folder_unsent";
/// Row key: the position in `PlannerState::pending`, big-endian.
const PENDING: &str = "folder_pending";
/// Row key: the record's sequence, big-endian.
const ISSUED: &str = "folder_issued";
/// Row key: author fingerprint, then epoch big-endian.
const PROGRESS: &str = "folder_progress";
/// Row key: the path; the value is the path.
const HELD_DELETES: &str = "folder_held_deletes";
/// Row key: the path; the value is the path.
const RESYNC_PATHS: &str = "folder_resync_paths";
/// Row key: the position in `PlannerState::refused_batches`, big-endian.
const REFUSED: &str = "folder_refused_batches";
/// Row key: the conflict copy's path.
const COPY_WAITS: &str = "folder_copy_waits";
/// Row key: the path; the value is every out-of-sync record at it, in state order.
pub(super) const OUT_OF_SYNC: &str = "out_of_sync";
/// Row key: author fingerprint, then epoch and sequence big-endian.
pub(super) const UNCOMMITTED: &str = "folder_uncommitted";
/// Row key: the author fingerprint.
pub(super) const BASES: &str = "folder_bases";
/// Row key: the path.
pub(super) const OWN_RECORDS: &str = "folder_own_records";
/// Row key: the path.
pub(super) const SOURCES: &str = "folder_sources";
/// The row tables store format 2 added; a store written before one of them lacks it until a
/// save needs it.
pub(super) const FORMAT_2_ROW_TABLES: [&str; 5] =
    [OUT_OF_SYNC, UNCOMMITTED, BASES, OWN_RECORDS, SOURCES];

const ROW_TABLES: [&str; 9] = [
    ENTRIES,
    UNSENT,
    PENDING,
    ISSUED,
    PROGRESS,
    HELD_DELETES,
    RESYNC_PATHS,
    REFUSED,
    COPY_WAITS,
];

pub(super) fn row_table(name: &'static str) -> RowTable {
    TableDefinition::new(name)
}

const FOLDER_STATE_NAME: &str = "folder_state";

#[derive(Serialize, Deserialize)]
struct Scalars {
    epoch: u64,
    next_seq: u64,
    resyncing: bool,
    cloned_identity: bool,
    cloned_authors: Vec<ClonedAuthor>,
    guard: GuardState,
}

type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

pub(super) fn create_tables(txn: &WriteTransaction) -> Result<(), StoreError> {
    txn.open_table(FOLDER_STATE)?;
    for name in ROW_TABLES {
        txn.open_table(row_table(name))?;
    }
    Ok(())
}

/// Removes the folder's state and every row of `extra` row tables (such as the hash cache).
pub(super) fn remove(
    txn: &WriteTransaction,
    folder: &str,
    extra: &[&'static str],
) -> Result<(), StoreError> {
    txn.open_table(FOLDER_STATE)?.remove(folder)?;
    for name in ROW_TABLES.iter().chain(extra) {
        replace_rows(txn, name, folder, Rows::new())?;
    }
    for name in FORMAT_2_ROW_TABLES {
        if has_table(txn, name)? {
            replace_rows(txn, name, folder, Rows::new())?;
        }
    }
    Ok(())
}

pub(super) fn save(
    txn: &WriteTransaction,
    folder: &str,
    state: &PlannerState,
) -> Result<(), StoreError> {
    // Destructured in full, so a new field fails to compile here until it is stored.
    let PlannerState {
        epoch,
        next_seq,
        progress,
        entries,
        unsent,
        pending,
        resyncing,
        issued,
        cloned_identity,
        cloned_authors,
        guard,
        held_local_deletes,
        resync_paths,
        refused_batches,
        copy_waits,
        out_of_sync,
        uncommitted,
        bases,
        own_records,
        sources,
    } = state;
    let scalars = encode(&Scalars {
        epoch: *epoch,
        next_seq: *next_seq,
        resyncing: *resyncing,
        cloned_identity: *cloned_identity,
        cloned_authors: cloned_authors.clone(),
        guard: guard.clone(),
    })?;
    let mut table = txn.open_table(FOLDER_STATE)?;
    let unchanged = table
        .get(folder)?
        .is_some_and(|stored| stored.value() == scalars.as_slice());
    if !unchanged {
        table.insert(folder, scalars.as_slice())?;
    }
    drop(table);

    let entry_rows = entries
        .iter()
        .map(|entry| Ok((path_key(entry.record.path.as_str()), encode(entry)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, ENTRIES, folder, entry_rows)?;
    let unsent_rows = unsent
        .iter()
        .map(|record| Ok((path_key(record.path.as_str()), encode(record)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, UNSENT, folder, unsent_rows)?;
    let pending_rows = (0u64..)
        .zip(pending)
        .map(|(position, record)| Ok((position.to_be_bytes().to_vec(), encode(record)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, PENDING, folder, pending_rows)?;
    let issued_rows = issued
        .iter()
        .map(|record| Ok((record.sequence.to_be_bytes().to_vec(), encode(record)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, ISSUED, folder, issued_rows)?;
    let progress_rows = progress
        .iter()
        .map(|author| {
            let mut key = author.author.as_bytes().to_vec();
            key.extend_from_slice(&author.progress.epoch.to_be_bytes());
            Ok((key, encode(author)?))
        })
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, PROGRESS, folder, progress_rows)?;
    let path_rows = |paths: &[syncroh_core::paths::NfcPath]| {
        paths
            .iter()
            .map(|path| Ok((path_key(path.as_str()), encode(path)?)))
            .collect::<Result<Rows, StoreError>>()
    };
    replace_rows(txn, HELD_DELETES, folder, path_rows(held_local_deletes)?)?;
    replace_rows(txn, RESYNC_PATHS, folder, path_rows(resync_paths)?)?;
    let refused_rows = (0u64..)
        .zip(refused_batches)
        .map(|(position, batch)| Ok((position.to_be_bytes().to_vec(), encode(batch)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, REFUSED, folder, refused_rows)?;
    let copy_rows = copy_waits
        .iter()
        .map(|wait| Ok((path_key(wait.copy.path.as_str()), encode(wait)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, COPY_WAITS, folder, copy_rows)?;
    let uncommitted_rows = uncommitted
        .iter()
        .map(|item| {
            let mut key = item.author.as_bytes().to_vec();
            key.extend_from_slice(&item.epoch.to_be_bytes());
            key.extend_from_slice(&item.sequence.to_be_bytes());
            Ok((key, encode(item)?))
        })
        .collect::<Result<Rows, StoreError>>()?;
    replace_format_2_rows(txn, UNCOMMITTED, folder, uncommitted_rows)?;
    let base_rows = bases
        .iter()
        .map(|known| Ok((known.author.as_bytes().to_vec(), encode(known)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_format_2_rows(txn, BASES, folder, base_rows)?;
    let own_rows = own_records
        .iter()
        .map(|own| Ok((path_key(own.record.path.as_str()), encode(own)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_format_2_rows(txn, OWN_RECORDS, folder, own_rows)?;
    let source_rows = sources
        .iter()
        .map(|path| Ok((path_key(path.path.as_str()), encode(path)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_format_2_rows(txn, SOURCES, folder, source_rows)?;
    if out_of_sync.is_empty() && !has_table(txn, OUT_OF_SYNC)? {
        return Ok(());
    }
    let mut by_path: BTreeMap<&str, Vec<&FileRecord>> = BTreeMap::new();
    for record in out_of_sync {
        by_path
            .entry(record.path.as_str())
            .or_default()
            .push(record);
    }
    let out_of_sync_rows = by_path
        .into_iter()
        .map(|(path, records)| Ok((path_key(path), encode(&records)?)))
        .collect::<Result<Rows, StoreError>>()?;
    replace_rows(txn, OUT_OF_SYNC, folder, out_of_sync_rows)
}

/// The epoch of the folder's saved state, if any.
pub(super) fn epoch(txn: &ReadTransaction, folder: &str) -> Result<Option<u64>, StoreError> {
    let table = txn.open_table(FOLDER_STATE)?;
    let Some(stored) = table.get(folder)? else {
        return Ok(None);
    };
    let scalars: Scalars = decode(FOLDER_STATE_NAME, stored.value())?;
    Ok(Some(scalars.epoch))
}

pub(super) fn load(
    txn: &ReadTransaction,
    folder: &str,
) -> Result<Option<PlannerState>, StoreError> {
    let table = txn.open_table(FOLDER_STATE)?;
    let Some(stored) = table.get(folder)? else {
        return Ok(None);
    };
    let scalars: Scalars = decode(FOLDER_STATE_NAME, stored.value())?;
    Ok(Some(PlannerState {
        epoch: scalars.epoch,
        next_seq: scalars.next_seq,
        progress: decode_rows(txn, PROGRESS, folder)?,
        entries: decode_rows(txn, ENTRIES, folder)?,
        unsent: decode_rows(txn, UNSENT, folder)?,
        pending: decode_rows(txn, PENDING, folder)?,
        resyncing: scalars.resyncing,
        issued: decode_rows(txn, ISSUED, folder)?,
        cloned_identity: scalars.cloned_identity,
        cloned_authors: scalars.cloned_authors,
        guard: scalars.guard,
        held_local_deletes: decode_rows(txn, HELD_DELETES, folder)?,
        resync_paths: decode_rows(txn, RESYNC_PATHS, folder)?,
        refused_batches: decode_rows(txn, REFUSED, folder)?,
        copy_waits: decode_rows(txn, COPY_WAITS, folder)?,
        out_of_sync: load_out_of_sync(txn, folder)?,
        uncommitted: decode_format_2_rows(txn, UNCOMMITTED, folder)?,
        bases: decode_format_2_rows(txn, BASES, folder)?,
        own_records: decode_format_2_rows(txn, OWN_RECORDS, folder)?,
        sources: decode_format_2_rows(txn, SOURCES, folder)?,
    }))
}

/// [`replace_rows`] for a format 2 table, which a store without it gets only once a row is
/// due.
fn replace_format_2_rows(
    txn: &WriteTransaction,
    name: &'static str,
    folder: &str,
    rows: Rows,
) -> Result<(), StoreError> {
    if rows.is_empty() && !has_table(txn, name)? {
        return Ok(());
    }
    replace_rows(txn, name, folder, rows)
}

/// The folder's rows of a format 2 table, none when the store lacks it.
fn decode_format_2_rows<T: serde::de::DeserializeOwned>(
    txn: &ReadTransaction,
    name: &'static str,
    folder: &str,
) -> Result<Vec<T>, StoreError> {
    match txn.open_table(row_table(name)) {
        Ok(table) => folder_rows(&table, folder)?
            .values()
            .map(|value| decode(name, value))
            .collect(),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// For a roll back to format 1, which has no send-only folders: every out-of-sync record
/// becomes a pending record of its folder, which that build merges as any device would. Does
/// nothing once the table is gone.
pub(super) fn out_of_sync_to_pending(txn: &WriteTransaction) -> Result<(), StoreError> {
    if !has_table(txn, OUT_OF_SYNC)? {
        return Ok(());
    }
    let mut by_folder: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for row in txn.open_table(row_table(OUT_OF_SYNC))?.iter()? {
        let (key, value) = row?;
        let records = by_folder.entry(key.value().0.to_owned()).or_default();
        for record in decode::<Vec<FileRecord>>(OUT_OF_SYNC, value.value())? {
            records.push(encode(&record)?);
        }
    }
    let mut pending = txn.open_table(row_table(PENDING))?;
    for (folder, records) in by_folder {
        let next = folder_rows(&pending, &folder)?
            .keys()
            .last()
            .and_then(|key| <[u8; 8]>::try_from(key.as_slice()).ok())
            .map_or(0, |key| u64::from_be_bytes(key) + 1);
        for (position, record) in (next..).zip(records) {
            let key = position.to_be_bytes();
            pending.insert((folder.as_str(), key.as_slice()), record.as_slice())?;
        }
    }
    Ok(())
}

/// Only a store of format 2 or later has the format 2 tables; tests still open format 1
/// stores, and a format 2 store written before `folder_uncommitted` lacks that one until a
/// save needs it.
fn has_table(txn: &WriteTransaction, name: &str) -> Result<bool, StoreError> {
    Ok(txn
        .list_tables()?
        .any(|table| redb::TableHandle::name(&table) == name))
}

fn load_out_of_sync(txn: &ReadTransaction, folder: &str) -> Result<Vec<FileRecord>, StoreError> {
    let table = match txn.open_table(row_table(OUT_OF_SYNC)) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut records = Vec::new();
    for value in folder_rows(&table, folder)?.values() {
        records.extend(decode::<Vec<FileRecord>>(OUT_OF_SYNC, value)?);
    }
    Ok(records)
}

fn path_key(path: &str) -> Vec<u8> {
    path.as_bytes().to_vec()
}

/// Makes the folder's rows in table `name` equal `wanted`, leaving equal rows untouched.
fn replace_rows(
    txn: &WriteTransaction,
    name: &'static str,
    folder: &str,
    mut wanted: Rows,
) -> Result<(), StoreError> {
    let mut table = txn.open_table(row_table(name))?;
    let mut stale = Vec::new();
    for (key, value) in folder_rows(&table, folder)? {
        match wanted.get(&key) {
            Some(want) if *want == value => {
                wanted.remove(&key);
            }
            Some(_) => {}
            None => stale.push(key),
        }
    }
    for key in stale {
        table.remove((folder, key.as_slice()))?;
    }
    for (key, value) in wanted {
        table.insert((folder, key.as_slice()), value.as_slice())?;
    }
    Ok(())
}

pub(super) fn folder_rows(
    table: &impl ReadableTable<(&'static str, &'static [u8]), &'static [u8]>,
    folder: &str,
) -> Result<Rows, StoreError> {
    let start: (&str, &[u8]) = (folder, &[]);
    let mut rows = Rows::new();
    for row in table.range(start..)? {
        let (key, value) = row?;
        let (row_folder, row_key) = key.value();
        if row_folder != folder {
            break;
        }
        rows.insert(row_key.to_vec(), value.value().to_vec());
    }
    Ok(rows)
}

fn decode_rows<T: serde::de::DeserializeOwned>(
    txn: &ReadTransaction,
    name: &'static str,
    folder: &str,
) -> Result<Vec<T>, StoreError> {
    folder_rows(&txn.open_table(row_table(name))?, folder)?
        .values()
        .map(|value| decode(name, value))
        .collect()
}
