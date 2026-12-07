// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Store format versions. A new file is created at version 1; each [`Migration`] in the
//! ordered list moves one version up or down. All steps of one open or roll-back run in a
//! single write transaction together with the version change, so a crash or a failing step
//! leaves the previous version and data in place.

use redb::WriteTransaction;

use super::acks::{ACKERS, ACKS};
use super::archive::{BATCH_ARCHIVE, LOG_ARCHIVE};
use super::batches::BATCH_BASES;
use super::envelope::encode;
use super::folder::{FORMAT_2_ROW_TABLES, row_table};
use super::meta::{self, META, META_NAME, STORE_ID_KEY};
use super::proposals::PROPOSALS;
use super::{StoreError, StoreId};

/// One format step: `up` takes the store from version `n` to `n + 1`, where `n` is the
/// migration's 1-based position in its list, and `down` undoes it. `up` keeps the data the
/// older version reads (copy into new tables or rows rather than rewriting in place), so `down`
/// only removes what `up` added and an older build sees its old data exactly. Both see the
/// whole store in one transaction and must give the same result when run twice.
///
/// A roll-back also bumps the store epoch in the same transaction. The rolled-back data
/// includes folder states saved before the newer build ran, older than what the newer build
/// sent; restoring a planner from one would sign different records under sequences peers have
/// already seen. So after a roll-back every folder state whose epoch is below the store epoch
/// ([`Store::folder_state_is_stale`]) must be treated by the driver as an index reset.
///
/// [`Store::folder_state_is_stale`]: super::Store::folder_state_is_stale
#[derive(Clone, Copy)]
pub struct Migration {
    pub up: fn(&WriteTransaction) -> Result<(), StoreError>,
    pub down: fn(&WriteTransaction) -> Result<(), StoreError>,
}

/// The production migrations, in order: entry `n - 1` goes from version `n` to `n + 1`.
pub const MIGRATIONS: &[Migration] = &[TO_2];

/// Version 2 adds empty tables for M2's trust operations and changes no existing table.
const TO_2: Migration = Migration {
    up: up_to_2,
    down: down_to_1,
};

fn up_to_2(txn: &WriteTransaction) -> Result<(), StoreError> {
    txn.open_table(LOG_ARCHIVE)?;
    txn.open_table(BATCH_ARCHIVE)?;
    txn.open_table(ACKS)?;
    txn.open_table(ACKERS)?;
    txn.open_table(PROPOSALS)?;
    txn.open_table(BATCH_BASES)?;
    for name in FORMAT_2_ROW_TABLES {
        txn.open_table(row_table(name))?;
    }
    Ok(())
}

/// Refused once the log starts from a snapshot: version 1 cannot read it, and putting the
/// archived entries back would lose every entry after the snapshot, revocations included.
/// Refused while any stored log entry has entry version 2 (a root rotation, or a spec with
/// `min_version` above 1), which version 1 cannot decode.
/// Refused too once compaction archived batches or a base was stored (M2 decision 2): version
/// 1 would serve a base without its marker, which no peer can verify, and would take the
/// replaced epochs again. A send-only device's out-of-sync records become pending records.
/// The roll-back's epoch bump resets every folder, so the uncommitted sequences and the
/// tracked history go with the acknowledgements.
fn down_to_1(txn: &WriteTransaction) -> Result<(), StoreError> {
    if super::log::log_starts_from_snapshot(txn)? {
        return Err(StoreError::LogSnapshotTooNew(1));
    }
    if super::log::holds_entries_above(txn, syncroh_core::log::FIRST_VERSION)? {
        return Err(StoreError::LogEntryTooNew(1));
    }
    if super::archive::holds_compacted_batches(txn)? {
        return Err(StoreError::CompactedTooNew(1));
    }
    txn.delete_table(LOG_ARCHIVE)?;
    txn.delete_table(BATCH_ARCHIVE)?;
    txn.delete_table(BATCH_BASES)?;
    txn.delete_table(ACKS)?;
    txn.delete_table(ACKERS)?;
    txn.delete_table(PROPOSALS)?;
    super::folder::out_of_sync_to_pending(txn)?;
    for name in FORMAT_2_ROW_TABLES {
        txn.delete_table(row_table(name))?;
    }
    Ok(())
}

pub(super) fn supported_version(migrations: &[Migration]) -> u32 {
    u32::try_from(migrations.len()).map_or(u32::MAX, |steps| steps.saturating_add(1))
}

/// Creates a version 1 store if the file is new, then runs every `up` step to the newest
/// version `migrations` knows.
pub(super) fn to_supported(
    txn: &WriteTransaction,
    migrations: &[Migration],
) -> Result<(), StoreError> {
    let supported = supported_version(migrations);
    let found = match stored_version(txn)? {
        Some(found) => found,
        None => {
            create_version_1(txn)?;
            1
        }
    };
    if found > supported {
        return Err(StoreError::NewerFormat { found, supported });
    }
    for from in found..supported {
        run_step(migrations, from, from + 1, |step| (step.up)(txn))?;
    }
    meta::set_version(txn, supported)
}

pub(super) fn roll_back(
    txn: &WriteTransaction,
    migrations: &[Migration],
    to_version: u32,
) -> Result<(), StoreError> {
    if to_version == 0 {
        return Err(StoreError::BadRollBackTarget(to_version));
    }
    let supported = supported_version(migrations);
    let found = stored_version(txn)?.ok_or(StoreError::Corrupt("the store has no meta table"))?;
    if found > supported {
        return Err(StoreError::NewerFormat { found, supported });
    }
    if to_version >= found {
        return Ok(());
    }
    for to in (to_version..found).rev() {
        run_step(migrations, to + 1, to, |step| (step.down)(txn))?;
    }
    meta::bump_epoch(txn, 0)?;
    meta::set_version(txn, to_version)
}

/// Runs the migration between `from` and `to` (one apart); the step's index is the lower one
/// minus 1.
fn run_step(
    migrations: &[Migration],
    from: u32,
    to: u32,
    run: impl FnOnce(&Migration) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let index = usize::try_from(from.min(to) - 1).unwrap_or(usize::MAX);
    let step = migrations
        .get(index)
        .ok_or(StoreError::Corrupt("no migration for a format version"))?;
    run(step).map_err(|source| StoreError::Migration {
        from,
        to,
        source: Box::new(source),
    })
}

fn stored_version(txn: &WriteTransaction) -> Result<Option<u32>, StoreError> {
    if !super::table_exists(txn, META_NAME)? {
        return Ok(None);
    }
    meta::version_in(&txn.open_table(META)?).map(Some)
}

fn create_version_1(txn: &WriteTransaction) -> Result<(), StoreError> {
    super::create_tables(txn)?;
    let mut store_id: StoreId = [0; 16];
    aws_lc_rs::rand::fill(&mut store_id).map_err(StoreError::Random)?;
    txn.open_table(META)?
        .insert(STORE_ID_KEY, encode(&store_id)?.as_slice())?;
    meta::bump_epoch(txn, 0)?;
    meta::set_version(txn, 1)
}
