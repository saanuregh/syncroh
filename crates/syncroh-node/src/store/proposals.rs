// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Open M-of-N proposals (`crate::proposals`), added by store format version 2.

use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use syncroh_core::crypto::FINGERPRINT_LEN;
use syncroh_core::log::LogHash;

use super::StoreError;
use super::envelope::{decode, encode};
use crate::proposals::Proposal;

pub(super) const PROPOSALS_NAME: &str = "proposals";
/// Proposal id (its entry's hash) to the envelope of the [`Proposal`] with its signatures.
pub(super) const PROPOSALS: TableDefinition<&[u8; FINGERPRINT_LEN], &[u8]> =
    TableDefinition::new(PROPOSALS_NAME);

pub(super) fn put(txn: &WriteTransaction, proposal: &Proposal) -> Result<(), StoreError> {
    let id = proposal.id()?;
    txn.open_table(PROPOSALS)?
        .insert(id.as_bytes(), encode(proposal)?.as_slice())?;
    Ok(())
}

pub(super) fn remove(txn: &WriteTransaction, ids: &[LogHash]) -> Result<(), StoreError> {
    let mut table = txn.open_table(PROPOSALS)?;
    for id in ids {
        table.remove(id.as_bytes())?;
    }
    Ok(())
}

pub(super) fn all(txn: &ReadTransaction) -> Result<Vec<Proposal>, StoreError> {
    let table = txn.open_table(PROPOSALS)?;
    let mut out = Vec::new();
    for row in table.iter()? {
        out.push(decode(PROPOSALS_NAME, row?.1.value())?);
    }
    Ok(out)
}
