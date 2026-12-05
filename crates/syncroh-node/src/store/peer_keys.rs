// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Full ML-DSA public keys of devices whose hello verified, keyed by fingerprint. The spec
//! holds only fingerprints; an admin certificate needs the whole key (decisions 49, 54).

use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint, PublicKey};

use super::StoreError;
use super::envelope::{decode, encode};

pub(super) const PEER_KEYS_NAME: &str = "peer_keys";
/// Device fingerprint to its [`PublicKey`].
pub(super) const PEER_KEYS: TableDefinition<&[u8; FINGERPRINT_LEN], &[u8]> =
    TableDefinition::new(PEER_KEYS_NAME);

/// Stores `key` under its own fingerprint, keeping one stored already.
pub(super) fn put(txn: &WriteTransaction, key: &PublicKey) -> Result<(), StoreError> {
    let fingerprint = key.fingerprint();
    let mut table = txn.open_table(PEER_KEYS)?;
    if table.get(fingerprint.as_bytes())?.is_none() {
        table.insert(fingerprint.as_bytes(), encode(key)?.as_slice())?;
    }
    Ok(())
}

pub(super) fn get(
    txn: &ReadTransaction,
    fingerprint: &Fingerprint,
) -> Result<Option<PublicKey>, StoreError> {
    let table = txn.open_table(PEER_KEYS)?;
    let Some(bytes) = table.get(fingerprint.as_bytes())? else {
        return Ok(None);
    };
    let key: PublicKey = decode(PEER_KEYS_NAME, bytes.value())?;
    if key.fingerprint() != *fingerprint {
        return Err(StoreError::Corrupt(
            "a stored peer key does not match its fingerprint",
        ));
    }
    Ok(Some(key))
}
