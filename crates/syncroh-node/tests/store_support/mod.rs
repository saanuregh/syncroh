// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures shared by the store test binaries; each binary uses only some of them.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, TableHandle};
use syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
use syncroh_core::guard::{DeleteBatch, DeleteSource, GuardState};
use syncroh_core::index::{
    BaseInfo, DeviceShort, FileRecord, IndexEntry, Kind, LocalState, SignedBatch, VersionVector,
};
use syncroh_core::log::{Entry, EntryBody, LogHash};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{
    AuthorProgress, AuthorState, ClonedAuthor, KnownBase, OwnRecord, PathSources, PlannerState,
    RecordSource, RefusedBatch, UncommittedSequence, WaitingCopy,
};

/// Table definitions copied from the store, for tests that inspect or damage the file.
pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
pub const FOLDER_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("folder_state");
pub const FOLDER_ENTRIES: TableDefinition<(&str, &[u8]), &[u8]> =
    TableDefinition::new("folder_entries");
pub const FOLDER_REFUSED: TableDefinition<(&str, &[u8]), &[u8]> =
    TableDefinition::new("folder_refused_batches");
pub const FOLDER_COPY_WAITS: TableDefinition<(&str, &[u8]), &[u8]> =
    TableDefinition::new("folder_copy_waits");
pub const OUT_OF_SYNC: TableDefinition<(&str, &[u8]), &[u8]> = TableDefinition::new("out_of_sync");
pub const FOLDER_UNCOMMITTED: TableDefinition<(&str, &[u8]), &[u8]> =
    TableDefinition::new("folder_uncommitted");
pub const FOLDER_KNOWN: TableDefinition<(&str, &[u8]), &[u8]> =
    TableDefinition::new("folder_known");
pub const BATCHES: TableDefinition<(&str, &[u8; 48], u64, u64), &[u8]> =
    TableDefinition::new("batches");
pub const LOG_ENTRIES: TableDefinition<&[u8; 48], &[u8]> = TableDefinition::new("log_entries");
pub const LOG_ARCHIVE: TableDefinition<&[u8; 48], &[u8]> = TableDefinition::new("log_archive");
pub const BATCH_ARCHIVE: TableDefinition<(&str, &[u8; 48], u64, u64), &[u8]> =
    TableDefinition::new("batch_archive");

/// A `limit` for `batches_from` that returns everything.
pub const ALL: usize = usize::MAX;

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), "device").unwrap()
}

pub fn fp(key: &SigningKey) -> Fingerprint {
    key.public().fingerprint()
}

pub fn nfc(path: &str) -> NfcPath {
    NfcPath::parse(path).unwrap()
}

pub fn record(path: &str, sequence: u64, size: u64) -> FileRecord {
    let mut version = VersionVector::new();
    version.bump(DeviceShort(7), sequence).unwrap();
    FileRecord {
        path: nfc(path),
        kind: Kind::File,
        deleted: false,
        size,
        mtime_ns: 1_700_000_000_000_000_000,
        exec: false,
        symlink_target: None,
        content: Some([size as u8; 32]),
        version: version.clone(),
        content_version: version,
        mode_version: VersionVector::new(),
        modified_by: DeviceShort(7),
        sequence,
    }
}

pub fn entry(path: &str, sequence: u64) -> IndexEntry {
    IndexEntry {
        record: record(path, sequence, sequence),
        local: LocalState::Present,
        disk_name: None,
    }
}

pub fn progress(author: &SigningKey, epoch: u64, next_seq: u64) -> AuthorState {
    AuthorState {
        author: fp(author),
        progress: AuthorProgress { epoch, next_seq },
    }
}

/// Sorted the way `Planner::state` produces it.
pub fn sample_state() -> PlannerState {
    let (a, b) = (key(1), key(2));
    let mut progress = vec![
        progress(&a, 10, 4),
        progress(&a, 11, 2),
        progress(&b, 10, 9),
    ];
    progress.sort_by_key(|state| (state.author, state.progress.epoch));
    PlannerState {
        epoch: 42,
        next_seq: 6,
        progress,
        entries: vec![entry("a.txt", 1), entry("dir/b.txt", 2), entry("z", 3)],
        unsent: vec![record("secret", 0, 5)],
        pending: vec![record("x", 4, 1), record("x", 5, 2), record("a.txt", 7, 3)],
        resyncing: true,
        issued: vec![record("a.txt", 4, 1), record("z", 5, 2)],
        cloned_identity: false,
        cloned_authors: vec![ClonedAuthor { author: fp(&b) }],
        guard: GuardState {
            paused_by: Some(DeleteSource::Incoming),
            window: vec![DeleteBatch {
                at: std::time::Duration::from_secs(1_700_000_000),
                count: 30,
                live_before: 100,
            }],
        },
        held_local_deletes: vec![path("dir/gone.txt"), path("old")],
        resync_paths: vec![path("being-written.bin")],
        refused_batches: vec![RefusedBatch {
            author: fp(&b),
            epoch: 10,
            first_seq: 3,
            path: path("locked/x"),
            deleted: true,
        }],
        copy_waits: vec![WaitingCopy {
            copy: record(
                "b.syncroh-conflict-20231114-221320-0a0b0c0d-01010101.txt",
                6,
                4,
            ),
            main: path("b.txt"),
            resolution: Some(entry("b.txt", 7)),
        }],
        out_of_sync: vec![
            record("held", 8, 6),
            record("held", 9, 7),
            record("y", 10, 8),
        ],
        uncommitted: vec![
            UncommittedSequence {
                author: fp(&a),
                epoch: 10,
                sequence: 3,
                path: Some(path("x")),
            },
            UncommittedSequence {
                author: fp(&b),
                epoch: 10,
                sequence: 3,
                path: None,
            },
        ],
        bases: vec![KnownBase {
            author: fp(&b),
            base: BaseInfo {
                replaced_epoch: 9,
                final_seq: 12,
                records: 4,
            },
        }],
        own_records: vec![OwnRecord {
            epoch: 10,
            record: record("x", 4, 3),
        }],
        sources: vec![PathSources {
            path: path("x"),
            sources: vec![RecordSource {
                author: fp(&a),
                epoch: 10,
                oldest: record("x", 2, 3).version,
            }],
        }],
    }
}

fn path(text: &str) -> NfcPath {
    NfcPath::parse(text).unwrap()
}

pub fn records(first_seq: u64, len: u64) -> Vec<FileRecord> {
    (0..len)
        .map(|i| record(&format!("f{}", first_seq + i), first_seq + i, i))
        .collect()
}

/// Signed for real; ML-DSA signatures are randomized, so two calls differ in signature only.
pub fn batch(
    author: &SigningKey,
    folder: &str,
    epoch: u64,
    first_seq: u64,
    len: u64,
) -> SignedBatch {
    let root = fp(&key(99));
    let records = records(first_seq, len);
    SignedBatch::sign(author, &root, folder.to_owned(), epoch, first_seq, records).unwrap()
}

pub fn db_path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("index.redb")
}

pub fn raw_get(path: &Path, table: TableDefinition<&str, &[u8]>, key: &str) -> Option<Vec<u8>> {
    let db = Database::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(table).unwrap();
    table.get(key).unwrap().map(|value| value.value().to_vec())
}

/// Deletes a table, as in a version 1 file written before the table existed.
pub fn raw_delete_table(db_path: &Path, table: TableDefinition<(&str, &[u8]), &[u8]>) {
    let db = Database::open(db_path).unwrap();
    let txn = db.begin_write().unwrap();
    assert!(txn.delete_table(table).unwrap());
    txn.commit().unwrap();
}

pub fn raw_set_format_version(path: &Path, version: u32) {
    let db = Database::open(path).unwrap();
    let txn = db.begin_write().unwrap();
    txn.open_table(META)
        .unwrap()
        .insert("format_version", version.to_be_bytes().as_slice())
        .unwrap();
    txn.commit().unwrap();
}

pub fn table_names(path: &Path) -> Vec<String> {
    let db = Database::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    let mut names: Vec<String> = txn
        .list_tables()
        .unwrap()
        .map(|table| table.name().to_owned())
        .collect();
    names.sort();
    names
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Stands in for the scanner's cache value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    pub size: u64,
    pub mtime_ns: i64,
    pub content: [u8; 32],
}

pub fn known(size: u64) -> Known {
    Known {
        size,
        mtime_ns: -1,
        content: [size as u8; 32],
    }
}

pub fn log_entries() -> Vec<Entry> {
    let root = key(50);
    let mut genesis = Entry::new(
        LogHash::ZERO,
        EntryBody::Genesis {
            root: root.public(),
            cluster_name: "home".to_owned(),
        },
    );
    genesis.sign(&root).unwrap();
    let mut cert = Entry::new(
        genesis.hash().unwrap(),
        EntryBody::AdminCert {
            device: fp(&key(1)),
            key: key(1).public(),
        },
    );
    cert.sign(&root).unwrap();
    vec![genesis, cert]
}
