// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The versioned envelope around every stored value: one format byte, then the postcard
//! encoding. Postcard is positional and names no fields, so old bytes decoded with a changed
//! type can silently yield wrong values; the format byte catches that only if the change came
//! with a new byte. So any change to a stored type (including types from syncroh-core) needs a
//! migration that rewrites the table's values under a new format byte, which that table then
//! expects here. The pinned-bytes test in `tests/store.rs` fails when a type changes without
//! one.

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::StoreError;

/// The format byte of every table, including those store format version 2 added.
pub(super) const VALUE_FORMAT: u8 = 1;

pub(super) fn wrap(payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + payload.len());
    bytes.push(VALUE_FORMAT);
    bytes.extend_from_slice(payload);
    bytes
}

pub(super) fn unwrap<'a>(table: &'static str, bytes: &'a [u8]) -> Result<&'a [u8], StoreError> {
    match bytes.split_first() {
        Some((&VALUE_FORMAT, payload)) => Ok(payload),
        Some((&found, _)) => Err(StoreError::ValueVersion {
            table,
            found,
            expected: VALUE_FORMAT,
        }),
        None => Err(StoreError::Corrupt("an empty value")),
    }
}

pub(super) fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, StoreError> {
    let payload = postcard::to_allocvec(value).map_err(StoreError::Encode)?;
    Ok(wrap(&payload))
}

pub(super) fn decode<T: DeserializeOwned>(
    table: &'static str,
    bytes: &[u8],
) -> Result<T, StoreError> {
    let payload = unwrap(table, bytes)?;
    let (value, rest) = postcard::take_from_bytes(payload)
        .map_err(|source| StoreError::Decode { table, source })?;
    if !rest.is_empty() {
        return Err(StoreError::Corrupt("a value has trailing bytes"));
    }
    Ok(value)
}
