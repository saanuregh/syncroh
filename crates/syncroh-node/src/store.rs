// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The index store: one redb file per device holding each folder's planner state, the signed
//! batches this device serves, the membership log, the device epoch, the scanner's hash
//! cache, the node's device record, the public keys of devices it has met, open M-of-N
//! proposals, members' signed acknowledgements, and archives of replaced log entries and
//! batches.
//!
//! The store is synchronous; the node calls it from `spawn_blocking`. Every commit except the
//! hash cache's is [`Durability::Immediate`], so such a method that returns `Ok` has reached
//! the disk. That is the write-ahead contract of `Command::SendBatch`: the driver stores
//! `Planner::state` and the batches with [`Store::save_folder_state_with_batches`] before it
//! sends them.
//!
//! Every value is wrapped in a versioned envelope (see `envelope.rs`) and the file carries a
//! format version that [`Store::open`] checks and migrates (see `migrate.rs`). [`Store::open`]
//! also creates any table added since the file was written; that needs no format change,
//! because an older build never opens a table it does not know.

mod acks;
mod archive;
mod batches;
mod envelope;
mod folder;
mod history;
mod known;
mod log;
mod meta;
mod migrate;
mod peer_keys;
mod proposals;

pub use acks::StoredAck;
pub use batches::BatchOutcome;
pub use history::FolderHistory;
pub use migrate::{MIGRATIONS, Migration};

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use redb::{Database, Durability, ReadOnlyDatabase, ReadableDatabase, WriteTransaction};
use serde::Serialize;
use serde::de::DeserializeOwned;
use syncroh_core::ack::SignedAck;
use syncroh_core::crypto::{Fingerprint, PublicKey};
use syncroh_core::index::SignedBatch;
use syncroh_core::log::{Entry, LogError, LogHash};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::PlannerState;

use crate::proposals::Proposal;

use meta::{DEVICE_RECORD_KEY, META, PAUSED_KEY, STORE_ID_KEY};

pub type StoreId = [u8; 16];

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(
        "the index store has format version {found}, but this build reads up to version \
         {supported}; it was left untouched (run the newer build, which wrote it)"
    )]
    NewerFormat { found: u32, supported: u32 },
    #[error("format version {0} is not a version to roll back to")]
    BadRollBackTarget(u32),
    #[error("the index store is damaged: {0}")]
    Corrupt(&'static str),
    #[error("a value in table {table} has format {found}; this build reads format {expected}")]
    ValueVersion {
        table: &'static str,
        found: u8,
        expected: u8,
    },
    #[error("decoding a value in table {table}")]
    Decode {
        table: &'static str,
        #[source]
        source: postcard::Error,
    },
    #[error("encoding a value for the index store")]
    Encode(#[source] postcard::Error),
    #[error(
        "a stored batch of {author} in epoch {epoch} already holds sequences of the batch \
         starting at {first_seq} with other records"
    )]
    BatchConflict {
        author: Fingerprint,
        epoch: u64,
        first_seq: u64,
    },
    #[error(
        "a base of {author} replaced epoch {epoch}, so the batch starting at {first_seq} \
         cannot be stored"
    )]
    BatchReplaced {
        author: Fingerprint,
        epoch: u64,
        first_seq: u64,
    },
    #[error("log entry parent {0} is not stored yet")]
    LogParentMissing(LogHash),
    #[error("a genesis log entry must have the all-zero parent and be the first entry stored")]
    LogGenesisNotFirst,
    #[error(
        "the membership log starts from a snapshot, which format version {0} cannot read; to \
         run an older build, enroll this device again with an empty state directory"
    )]
    LogSnapshotTooNew(u32),
    #[error(
        "the membership log holds entries of a newer entry version (a root rotation, or a \
         cluster minimum version above 1), which format version {0} cannot decode; to run an \
         older build, enroll this device again with an empty state directory"
    )]
    LogEntryTooNew(u32),
    #[error(
        "this device compacted index history, which format version {0} cannot serve; to run \
         an older build, enroll this device again with an empty state directory"
    )]
    CompactedTooNew(u32),
    #[error("log entry in the index store")]
    Log(#[from] LogError),
    #[error("migrating the index store from format version {from} to {to}")]
    Migration {
        from: u32,
        to: u32,
        #[source]
        source: Box<StoreError>,
    },
    #[error("generating the index store id")]
    Random(#[source] aws_lc_rs::error::Unspecified),
    #[error("opening the index store")]
    Database(#[from] redb::DatabaseError),
    #[error("index store transaction")]
    Transaction(#[from] redb::TransactionError),
    #[error("index store table")]
    Table(#[from] redb::TableError),
    #[error("index store storage")]
    Storage(#[from] redb::StorageError),
    #[error("committing to the index store")]
    Commit(#[from] redb::CommitError),
    #[error("index store durability")]
    Durability(#[from] redb::SetDurabilityError),
}

pub struct Store {
    db: Database,
    format_version: u32,
    store_id: StoreId,
    /// Whether `batch_bases` may exist, so storing a batch looks for a base that replaced its
    /// epoch only then, without listing the tables each time. Set before a commit that may
    /// create the table, inside the write transaction, so a later writer sees it; a stale
    /// `true` only opens (and creates) an empty table.
    bases_table: AtomicBool,
}

impl Store {
    /// Opens or creates the store at `path` with the production [`MIGRATIONS`].
    pub fn open(path: impl AsRef<Path>) -> Result<Store, StoreError> {
        Store::open_with(path, MIGRATIONS)
    }

    /// Opens or creates the store, migrating an older format up to `1 + migrations.len()`.
    /// The version of an existing file is read through a read-only handle, so a newer format
    /// is refused without writing a byte, unless the file needs crash repair, which redb does
    /// before the version can be read.
    pub fn open_with(
        path: impl AsRef<Path>,
        migrations: &[Migration],
    ) -> Result<Store, StoreError> {
        let path = path.as_ref();
        let supported = migrate::supported_version(migrations);
        if let Some(found) = existing_version(path)?
            && found > supported
        {
            return Err(StoreError::NewerFormat { found, supported });
        }
        let db = Database::create(path)?;
        let txn = begin_durable_write(&db)?;
        migrate::to_supported(&txn, migrations)?;
        create_tables(&txn)?;
        let bases_table = table_exists(&txn, batches::BATCH_BASES_NAME)?;
        txn.commit()?;
        let store_id = meta::read(&db.begin_read()?.open_table(META)?, STORE_ID_KEY)?;
        Ok(Store {
            db,
            format_version: supported,
            store_id,
            bases_table: AtomicBool::new(bases_table),
        })
    }

    /// Runs the `down` steps of `migrations` from the file's format version to `to_version` in
    /// one transaction that also bumps the store epoch, so an older build can open it again
    /// (see [`Migration`] for what the driver must do next). Rolling back to the current
    /// version or above does nothing and writes nothing.
    pub fn roll_back(
        path: impl AsRef<Path>,
        migrations: &[Migration],
        to_version: u32,
    ) -> Result<(), StoreError> {
        let path = path.as_ref();
        if to_version == 0 {
            return Err(StoreError::BadRollBackTarget(to_version));
        }
        let supported = migrate::supported_version(migrations);
        match existing_version(path)? {
            Some(found) if found > supported => {
                return Err(StoreError::NewerFormat { found, supported });
            }
            Some(found) if to_version >= found => return Ok(()),
            _ => {}
        }
        let db = Database::open(path)?;
        let txn = begin_durable_write(&db)?;
        migrate::roll_back(&txn, migrations, to_version)?;
        txn.commit()?;
        Ok(())
    }

    pub fn format_version(&self) -> u32 {
        self.format_version
    }

    /// Random, fixed when the file is created; a different id means a different index.
    pub fn store_id(&self) -> StoreId {
        self.store_id
    }

    /// The device's index epoch, in unix milliseconds or above.
    pub fn epoch(&self) -> Result<u64, StoreError> {
        meta::epoch(&self.db.begin_read()?.open_table(META)?)
    }

    /// Starts a new epoch after an index reset: `max(stored + 1, unix milliseconds)`. An epoch
    /// never repeats while the file survives; a recreated file starts at the current
    /// millisecond, past every earlier epoch unless bumps outran the clock, which
    /// [`Store::bump_epoch_past`] covers once the device learns its old epochs from peers.
    /// Stored data is kept.
    pub fn bump_epoch(&self) -> Result<u64, StoreError> {
        self.bump_epoch_past(0)
    }

    /// As [`Store::bump_epoch`], and also above `min`, such as the highest epoch of this
    /// device that peers still hold.
    pub fn bump_epoch_past(&self, min: u64) -> Result<u64, StoreError> {
        self.write(Durability::Immediate, |txn| meta::bump_epoch(txn, min))
    }

    /// What the node recorded at the device's first start, such as the key backend and device
    /// fingerprint (decision 37); the value type belongs to the caller. `None` until set.
    pub fn device_record<T: DeserializeOwned>(&self) -> Result<Option<T>, StoreError> {
        meta::read_optional(&self.db.begin_read()?.open_table(META)?, DEVICE_RECORD_KEY)
    }

    /// Replaces the device record. Durable when it returns.
    pub fn set_device_record<T: Serialize>(&self, record: &T) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| {
            meta::write(txn, DEVICE_RECORD_KEY, record)
        })
    }

    /// Whether the user paused syncing on this device.
    pub fn paused(&self) -> Result<bool, StoreError> {
        let paused = meta::read_optional(&self.db.begin_read()?.open_table(META)?, PAUSED_KEY)?;
        Ok(paused.unwrap_or(false))
    }

    /// Durable when it returns.
    pub fn set_paused(&self, paused: bool) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| {
            meta::write(txn, PAUSED_KEY, &paused)
        })
    }

    /// Replaces the folder's saved state, writing only the rows that changed. Durable when it
    /// returns.
    pub fn save_folder_state(&self, folder: &str, state: &PlannerState) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| {
            folder::save(txn, folder, state)
        })
    }

    /// Saves the folder's state and stores the batches it is about to send in one durable
    /// commit: the write-ahead step before `Command::SendBatch`. A batch that conflicts with a
    /// stored one ([`BatchOutcome::Conflict`]) or whose epoch a stored base replaced
    /// ([`BatchOutcome::Replaced`]) fails the call and nothing is saved; one stored already is
    /// kept.
    pub fn save_folder_state_with_batches(
        &self,
        folder: &str,
        state: &PlannerState,
        batches: &[SignedBatch],
    ) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| {
            folder::save(txn, folder, state)?;
            for batch in batches {
                let (author, epoch, first_seq) = (batch.author, batch.epoch, batch.first_seq);
                match self.put_batch_in(txn, batch)? {
                    BatchOutcome::New | BatchOutcome::Same => {}
                    BatchOutcome::Conflict => {
                        return Err(StoreError::BatchConflict {
                            author,
                            epoch,
                            first_seq,
                        });
                    }
                    BatchOutcome::Replaced => {
                        return Err(StoreError::BatchReplaced {
                            author,
                            epoch,
                            first_seq,
                        });
                    }
                }
            }
            Ok(())
        })
    }

    /// The saved state, or `None` for a folder never saved. Entries, unsent, issued records and
    /// progress come back sorted by path, sequence and (author, epoch), as
    /// `Planner::state` produces them; pending records keep their order.
    pub fn load_folder_state(&self, folder: &str) -> Result<Option<PlannerState>, StoreError> {
        folder::load(&self.db.begin_read()?, folder)
    }

    /// Whether the folder has a saved state from an older store epoch, as after a roll-back:
    /// the driver must treat it as an index reset rather than restore it. `false` for a folder
    /// never saved. A folder that compacted its history signs in an epoch above the store's
    /// (M2 decision 2), and a roll-back refuses such a store, so only an older one is stale.
    pub fn folder_state_is_stale(&self, folder: &str) -> Result<bool, StoreError> {
        let txn = self.db.begin_read()?;
        let store_epoch = meta::epoch(&txn.open_table(META)?)?;
        Ok(folder::epoch(&txn, folder)?.is_some_and(|epoch| epoch < store_epoch))
    }

    /// The history a planner tracks for compaction, rebuilt from the folder's stored batches
    /// and bases, for a state saved before the planner tracked it.
    pub fn folder_history(
        &self,
        folder: &str,
        me: &Fingerprint,
    ) -> Result<FolderHistory, StoreError> {
        history::of(&self.db.begin_read()?, folder, me)
    }

    /// Removes the folder's state, hash cache, batches and acknowledgements in one durable
    /// commit.
    pub fn remove_folder(&self, folder: &str) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| {
            folder::remove(txn, folder, &[known::KNOWN])?;
            acks::remove_folder(txn, folder)?;
            batches::remove_folder(txn, folder)
        })
    }

    /// Stores what a signed acknowledgement raises, for the authors `is_device` accepts; only
    /// for one that passed `SignedAck::check`. `now_s` caps its signing time as the acker's
    /// last-heard time. Returns whether it raised a stored sequence or epoch or was signed
    /// after the latest stored one, which is when to pass it on. An acknowledgement from an
    /// older index epoch of its acker than the stored one is ignored, and a newer epoch
    /// replaces the older one's rows. Durable when it returns.
    pub fn put_ack(
        &self,
        ack: &SignedAck,
        now_s: u64,
        is_device: impl Fn(&Fingerprint) -> bool,
    ) -> Result<bool, StoreError> {
        self.write(Durability::Immediate, |txn| {
            acks::put(txn, ack, now_s, is_device)
        })
    }

    /// What each acker acknowledged of `folder`, by acker.
    pub fn folder_acks(&self, folder: &str) -> Result<Vec<StoredAck>, StoreError> {
        acks::folder(&self.db.begin_read()?, folder)
    }

    /// Drops every acker's acknowledgements of a folder that `keep(folder, acker)` refuses,
    /// as for a device the spec removed from the folder; returns how many ackers went.
    pub fn retain_acks(
        &self,
        keep: impl Fn(&str, &Fingerprint) -> bool,
    ) -> Result<usize, StoreError> {
        self.write(Durability::Immediate, |txn| acks::retain(txn, keep))
    }

    /// Stores a relayed batch to serve later. Only for batches that passed
    /// `SignedBatch::verify`: the store compares records, not signatures. A conflicting batch
    /// is not stored, nor one of an epoch a stored base replaced. Storing a base archives its
    /// author's replaced epochs in the same commit.
    pub fn put_batch(&self, batch: &SignedBatch) -> Result<BatchOutcome, StoreError> {
        self.write(Durability::Immediate, |txn| self.put_batch_in(txn, batch))
    }

    /// Up to `limit` of the author's batches for the folder and epoch that hold sequence `seq`
    /// or later, in sequence order. A batch that starts before `seq` but reaches it is included
    /// whole, since a signed batch cannot be split. The next page starts at the last batch's
    /// `first_seq + records.len()`.
    pub fn batches_from(
        &self,
        folder: &str,
        author: &Fingerprint,
        epoch: u64,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<SignedBatch>, StoreError> {
        batches::from(&self.db.begin_read()?, folder, author, epoch, seq, limit)
    }

    /// Every (author, epoch) with stored batches for the folder, sorted.
    pub fn batch_epochs(&self, folder: &str) -> Result<Vec<(Fingerprint, u64)>, StoreError> {
        batches::epochs(&self.db.begin_read()?, folder)
    }

    /// Adds or replaces hash cache values by path. Not durable on its own: a crash may lose
    /// the latest calls (the next durable commit or a clean close keeps them), which costs
    /// only re-hashing.
    pub fn save_known<T: Serialize>(
        &self,
        folder: &str,
        entries: &[(NfcPath, T)],
    ) -> Result<(), StoreError> {
        self.write(Durability::None, |txn| known::save(txn, folder, entries))
    }

    pub fn load_known<T: DeserializeOwned>(
        &self,
        folder: &str,
    ) -> Result<BTreeMap<NfcPath, T>, StoreError> {
        known::load(&self.db.begin_read()?, folder)
    }

    /// Not durable on its own, as with [`Store::save_known`].
    pub fn remove_known(&self, folder: &str, paths: &[NfcPath]) -> Result<(), StoreError> {
        self.write(Durability::None, |txn| known::remove(txn, folder, paths))
    }

    /// Stores a membership log entry once, keyed by its hash; returns whether it was new. Its
    /// parents (both, for a merge) must be stored first; a genesis entry only into an empty
    /// log.
    pub fn put_log_entry(&self, entry: &Entry) -> Result<bool, StoreError> {
        self.write(Durability::Immediate, |txn| log::put(txn, entry))
    }

    /// Stores several entries, in order, in one durable commit; returns how many were new. A
    /// failing entry stores none of them. Each entry's parents must be stored or come earlier.
    pub fn put_log_entries(&self, entries: &[Entry]) -> Result<usize, StoreError> {
        self.write(Durability::Immediate, |txn| {
            let mut added = 0;
            for entry in entries {
                added += usize::from(log::put(txn, entry)?);
            }
            Ok(added)
        })
    }

    /// Remembers a device's public key once its hello verified. Durable when it returns; a
    /// caller that only wants new keys reads [`Store::peer_key`] first, to skip the commit.
    pub fn put_peer_key(&self, key: &PublicKey) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| peer_keys::put(txn, key))
    }

    /// The public key of a device this one has met, if any.
    pub fn peer_key(&self, fingerprint: &Fingerprint) -> Result<Option<PublicKey>, StoreError> {
        peer_keys::get(&self.db.begin_read()?, fingerprint)
    }

    /// Stores `proposal` under its id, replacing the copy stored before. Durable when it
    /// returns.
    pub fn put_proposal(&self, proposal: &Proposal) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| proposals::put(txn, proposal))
    }

    /// Removes the proposals with these ids; missing ones are skipped.
    pub fn remove_proposals(&self, ids: &[LogHash]) -> Result<(), StoreError> {
        self.write(Durability::Immediate, |txn| proposals::remove(txn, ids))
    }

    /// Every stored proposal, open or not, by id.
    pub fn proposals(&self) -> Result<Vec<Proposal>, StoreError> {
        proposals::all(&self.db.begin_read()?)
    }

    /// Deletes every archived log entry and batch (`syncroh store vacuum`); returns how many
    /// rows were removed. Durable when it returns.
    pub fn vacuum_archives(&self) -> Result<u64, StoreError> {
        self.write(Durability::Immediate, archive::vacuum)
    }

    /// Every stored log entry in arrival order, which puts parents before children.
    pub fn log_entries(&self) -> Result<Vec<Entry>, StoreError> {
        log::entries(&self.db.begin_read()?)
    }

    /// Makes the stored log `kept`, which starts from a snapshot, in one durable commit: every
    /// other stored entry, and every entry of `replaced` (received in the same batch, then
    /// pruned), moves to the log archive. Returns how many entries were archived.
    pub fn rebase_log(&self, kept: &[Entry], replaced: &[Entry]) -> Result<usize, StoreError> {
        self.write(Durability::Immediate, |txn| {
            log::rebase(txn, kept, replaced)
        })
    }

    /// The hashes of the archived log entries, which a log from a snapshot treats as pruned.
    pub fn archived_log_hashes(&self) -> Result<Vec<LogHash>, StoreError> {
        log::archived_hashes(&self.db.begin_read()?)
    }

    fn put_batch_in(
        &self,
        txn: &WriteTransaction,
        batch: &SignedBatch,
    ) -> Result<BatchOutcome, StoreError> {
        if batch.base.is_some() {
            self.bases_table.store(true, Ordering::Release);
        }
        batches::put(txn, batch, self.bases_table.load(Ordering::Acquire))
    }

    fn write<T>(
        &self,
        durability: Durability,
        work: impl FnOnce(&WriteTransaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut txn = self.db.begin_write()?;
        txn.set_durability(durability)?;
        // An error drops `txn` uncommitted, which rolls it back.
        let out = work(&txn)?;
        txn.commit()?;
        Ok(out)
    }
}

fn begin_durable_write(db: &Database) -> Result<WriteTransaction, StoreError> {
    let mut txn = db.begin_write()?;
    txn.set_durability(Durability::Immediate)?;
    Ok(txn)
}

/// The format version of an existing file, read through a read-only handle. `None` for a
/// missing or empty file, a file without the meta table, or one that needs crash repair: the
/// read-write open then creates or repairs it, and `migrate` checks the version again.
fn existing_version(path: &Path) -> Result<Option<u32>, StoreError> {
    // A metadata error resurfaces from the read-write open.
    if std::fs::metadata(path).map_or(true, |file| file.len() == 0) {
        return Ok(None);
    }
    let db = match ReadOnlyDatabase::open(path) {
        Ok(db) => db,
        Err(redb::DatabaseError::RepairAborted) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    meta::read_version(&db.begin_read()?)
}

/// Whether the store has the table `name`. A write transaction creates a table it opens, so
/// code that must not add a table to an older format asks first.
fn table_exists(txn: &WriteTransaction, name: &str) -> Result<bool, StoreError> {
    Ok(txn
        .list_tables()?
        .any(|table| redb::TableHandle::name(&table) == name))
}

/// Every table of the current format; opening one in a write transaction creates it.
fn create_tables(txn: &WriteTransaction) -> Result<(), StoreError> {
    txn.open_table(META)?;
    txn.open_table(batches::BATCHES)?;
    txn.open_table(log::LOG_ENTRIES)?;
    txn.open_table(log::LOG_ORDER)?;
    txn.open_table(peer_keys::PEER_KEYS)?;
    folder::create_tables(txn)?;
    txn.open_table(folder::row_table(known::KNOWN))?;
    Ok(())
}
