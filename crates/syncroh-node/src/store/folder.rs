// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A folder's [`PlannerState`] stored as rows, so a save rewrites only the rows that changed:
//! scalars in `folder_state`, and one row per index entry, unsent record, pending record,
//! issued record and (author, epoch) progress in the tables below.

use std::collections::BTreeMap;

use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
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

const ROW_TABLES: [&str; 5] = [ENTRIES, UNSENT, PENDING, ISSUED, PROGRESS];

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
    } = state;
    let scalars = encode(&Scalars {
        epoch: *epoch,
        next_seq: *next_seq,
        resyncing: *resyncing,
        cloned_identity: *cloned_identity,
        cloned_authors: cloned_authors.clone(),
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
    replace_rows(txn, PROGRESS, folder, progress_rows)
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
    }))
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
