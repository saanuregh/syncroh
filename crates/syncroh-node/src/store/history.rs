// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The history a planner tracks for compaction (M2 decision 2), rebuilt from the stored
//! batches for a folder state saved before it was tracked. The store holds no replaced epoch,
//! but not every stored batch was admitted: the transport stores a verified batch before the
//! planner judges it. The rebuild is therefore conservative: a batch the planner refused or
//! has not committed only adds sources, and a tombstone is pruned, or a file cleaned up as an
//! orphan, only when every source allows it; a base it has not committed keeps
//! `bases_complete` false, which holds both back. This device's own records come only from
//! batches it signed.

use std::collections::BTreeMap;

use redb::{ReadTransaction, ReadableTable, TableError};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};
use syncroh_core::index::{BaseInfo, FileRecord, SignedBatch, VersionVector};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{KnownBase, OwnRecord, PathSources, RecordSource};

use super::StoreError;
use super::batches::{BATCH_BASES, BATCH_BASES_NAME, BATCHES, BATCHES_NAME};
use super::envelope::decode;

/// What [`super::Store::folder_history`] returns, sorted as `PlannerState` keeps it.
#[derive(Debug, Default)]
pub struct FolderHistory {
    pub bases: Vec<KnownBase>,
    pub own_records: Vec<OwnRecord>,
    pub sources: Vec<PathSources>,
}

pub(super) fn of(
    txn: &ReadTransaction,
    folder: &str,
    me: &Fingerprint,
) -> Result<FolderHistory, StoreError> {
    let low = (folder, &[0; FINGERPRINT_LEN], 0, 0);
    let high = (folder, &[0xff; FINGERPRINT_LEN], u64::MAX, u64::MAX);
    let mut sources: BTreeMap<NfcPath, BTreeMap<(Fingerprint, u64), VersionVector>> =
        BTreeMap::new();
    let mut own: BTreeMap<NfcPath, (u64, FileRecord)> = BTreeMap::new();
    for row in txn.open_table(BATCHES)?.range(low..=high)? {
        let batch: SignedBatch = decode(BATCHES_NAME, row?.1.value())?;
        for record in batch.records {
            sources
                .entry(record.path.clone())
                .or_default()
                .entry((batch.author, batch.epoch))
                .or_insert_with(|| record.version.clone());
            if batch.author == *me {
                own.insert(record.path.clone(), (batch.epoch, record));
            }
        }
    }
    let mut bases: BTreeMap<Fingerprint, BaseInfo> = BTreeMap::new();
    match txn.open_table(BATCH_BASES) {
        Ok(table) => {
            for row in table.range(low..=high)? {
                let (key, value) = row?;
                let base: BaseInfo = decode(BATCH_BASES_NAME, value.value())?;
                bases.insert(Fingerprint::from_bytes(*key.value().1), base);
            }
        }
        Err(TableError::TableDoesNotExist(_)) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(FolderHistory {
        bases: bases
            .into_iter()
            .map(|(author, base)| KnownBase { author, base })
            .collect(),
        own_records: own
            .into_values()
            .map(|(epoch, record)| OwnRecord { epoch, record })
            .collect(),
        sources: sources
            .into_iter()
            .map(|(path, sources)| PathSources {
                path,
                sources: sources
                    .into_iter()
                    .map(|((author, epoch), oldest)| RecordSource {
                        author,
                        epoch,
                        oldest,
                    })
                    .collect(),
            })
            .collect(),
    })
}
