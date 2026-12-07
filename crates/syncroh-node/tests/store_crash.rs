// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

mod store_support;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use redb::Database;
use store_support::*;
use syncroh_core::index::IndexEntry;
use syncroh_core::planner::PlannerState;
use syncroh_node::store::Store;

const CRASH_CHILD: &str = "SYNCROH_STORE_CRASH_CHILD";

/// State number `k`: every row carries `k`, and the row count varies with `k`, so a partly
/// written state cannot equal any `crash_state`.
fn crash_state(k: u64) -> PlannerState {
    let count = 200 + (k % 7) * 50;
    let mut entries: Vec<IndexEntry> = (0..count)
        .map(|i| entry(&format!("dir{}/file{i}", i % 10), k))
        .collect();
    entries.sort_by(|x, y| x.record.path.cmp(&y.record.path));
    PlannerState {
        epoch: 1,
        next_seq: k,
        progress: vec![progress(&key(1), 1, k)],
        entries,
        unsent: Vec::new(),
        pending: (0..k % 5).map(|i| record("p", k, i)).collect(),
        resyncing: false,
        issued: vec![record("i", k, k)],
        cloned_identity: false,
        cloned_authors: Vec::new(),
        guard: Default::default(),
        held_local_deletes: Vec::new(),
        resync_paths: Vec::new(),
        refused_batches: Vec::new(),
        copy_waits: Vec::new(),
        out_of_sync: Vec::new(),
        uncommitted: Vec::new(),
        bases: Vec::new(),
        own_records: Vec::new(),
        sources: Vec::new(),
    }
}

/// Writes `crash_state(1..)` and its batch durably forever, printing each committed number.
fn crash_child(path: &Path) {
    let store = Store::open(path).unwrap();
    let author = key(1);
    for k in 1..100_000 {
        let sent = batch(&author, "photos", 1, k, 1);
        store
            .save_folder_state_with_batches("photos", &crash_state(k), &[sent])
            .unwrap();
        println!("committed {k}");
    }
}

#[test]
fn crash_mid_commit_leaves_previous_state() {
    if let Some(path) = std::env::var_os(CRASH_CHILD) {
        crash_child(Path::new(&path));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);

    // A child process saves states in a loop and is killed while writing.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "crash_mid_commit_leaves_previous_state",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CRASH_CHILD, &path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut last_committed = 0;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        if let Some(k) = line.unwrap().strip_prefix("committed ") {
            last_committed = k.parse().unwrap();
            if last_committed >= 20 {
                break;
            }
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(last_committed >= 20, "the child stopped early");

    let store = Store::open(&path).unwrap();
    let saved = store.load_folder_state("photos").unwrap().unwrap();
    assert!(saved.next_seq >= last_committed);
    assert_eq!(saved, crash_state(saved.next_seq));
    // The batches commit with the state that issued them: exactly 1..=next_seq are stored.
    let sent = store
        .batches_from("photos", &fp(&key(1)), 1, 1, ALL)
        .unwrap();
    assert_eq!(sent.len() as u64, saved.next_seq);
    assert_eq!(sent.last().unwrap().first_seq, saved.next_seq);
    drop(store);

    // A write transaction dropped before commit leaves the committed state.
    let db = Database::open(&path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut entries = txn.open_table(FOLDER_ENTRIES).unwrap();
        entries.retain(|_, _| false).unwrap();
        txn.open_table(FOLDER_STATE)
            .unwrap()
            .insert("photos", [1u8, 0].as_slice())
            .unwrap();
    }
    drop(txn);
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.load_folder_state("photos").unwrap(), Some(saved));
}
