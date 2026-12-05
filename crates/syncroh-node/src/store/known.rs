// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Per-folder cache of what the scanner already hashed, keyed by (folder, path), so a restart
//! does not hash every file again. The value type belongs to the caller.

use std::collections::BTreeMap;

use redb::{ReadTransaction, ReadableTable, WriteTransaction};
use serde::Serialize;
use serde::de::DeserializeOwned;
use syncroh_core::paths::NfcPath;

use super::StoreError;
use super::envelope::{decode, encode};
use super::folder::{folder_rows, row_table};

pub(super) const KNOWN: &str = "folder_known";

/// Inserts or replaces each path's value, skipping values that are already stored.
pub(super) fn save<T: Serialize>(
    txn: &WriteTransaction,
    folder: &str,
    entries: &[(NfcPath, T)],
) -> Result<(), StoreError> {
    let mut table = txn.open_table(row_table(KNOWN))?;
    for (path, value) in entries {
        let key = (folder, path.as_str().as_bytes());
        let value = encode(value)?;
        let unchanged = table
            .get(key)?
            .is_some_and(|stored| stored.value() == value.as_slice());
        if !unchanged {
            table.insert(key, value.as_slice())?;
        }
    }
    Ok(())
}

pub(super) fn load<T: DeserializeOwned>(
    txn: &ReadTransaction,
    folder: &str,
) -> Result<BTreeMap<NfcPath, T>, StoreError> {
    folder_rows(&txn.open_table(row_table(KNOWN))?, folder)?
        .into_iter()
        .map(|(key, value)| {
            let path = String::from_utf8(key)
                .ok()
                .and_then(|path| NfcPath::parse(&path).ok())
                .ok_or(StoreError::Corrupt("the hash cache holds an invalid path"))?;
            Ok((path, decode(KNOWN, &value)?))
        })
        .collect()
}

pub(super) fn remove(
    txn: &WriteTransaction,
    folder: &str,
    paths: &[NfcPath],
) -> Result<(), StoreError> {
    let mut table = txn.open_table(row_table(KNOWN))?;
    for path in paths {
        table.remove((folder, path.as_str().as_bytes()))?;
    }
    Ok(())
}
