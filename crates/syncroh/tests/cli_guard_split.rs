// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A mass delete that reaches the delete guard as several scans (M3 decision 22), on two
//! localhost daemons with the default guard settings. Ported from the VM trial's debug record
//! (`split_scan_fewer_than_threshold_first`), where the first scan's deletes, under the
//! threshold, went out before the folder paused.

#![cfg(unix)]

mod cli_support;

use std::fs;
use std::time::Duration;

use cli_support::*;

const BATCH: usize = 150;

fn count(device: &Device) -> usize {
    fs::read_dir(device.folder("docs").join("batch"))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

fn list(device: &Device) -> String {
    device.ok(&["folder", "list"])
}

fn remove(device: &Device, range: std::ops::RangeInclusive<usize>) {
    for i in range {
        fs::remove_file(device.folder("docs").join(format!("batch/f{i}.txt"))).unwrap();
    }
}

/// Six other files and 150 in `batch`, synced; then the trial's first subtest: a mass delete
/// on `a`, held, rejected on `a`, so `a` writes the files back and rescans them.
fn after_subtest_one(pair: &Pair) {
    let (a, b) = (&pair.a, &pair.b);
    for name in [
        "hello.txt",
        "lossy.bin",
        "notes.txt",
        "notes.c.txt",
        "sleep.bin",
        "power.bin",
    ] {
        fs::write(a.folder("docs").join(name), name).unwrap();
    }
    wait_until("b has the other files", || {
        b.folder("docs").join("power.bin").exists()
    });
    fs::create_dir_all(a.folder("docs").join("batch")).unwrap();
    for i in 1..=BATCH {
        fs::write(
            a.folder("docs").join(format!("batch/f{i}.txt")),
            format!("{i}\n"),
        )
        .unwrap();
    }
    wait_until("b has 150", || count(b) == BATCH);
    fs::remove_dir_all(a.folder("docs").join("batch")).unwrap();
    wait_until("a pauses for local deletes", || {
        list(a).contains("paused: the delete guard holds local deletes")
    });
    a.ok(&["folder", "reject", "docs"]);
    wait_until("a has 150 again", || count(a) == BATCH);
    wait_until("a runs", || list(a).contains("folder docs running"));
    assert_eq!(count(b), BATCH, "b after subtest 1");
    // Let every scan the restore caused finish.
    std::thread::sleep(Duration::from_secs(3));
}

/// 50 files go, then, after more than the watcher's debounce but within the guard's quiet
/// period, the other 100 and their directory: two scans. `a` pauses holding every delete and
/// `b` deletes nothing; after `a`'s user confirms, `b` holds all 150 incoming deletes.
#[test]
fn split_scan_fewer_than_threshold_first() {
    let pair = Pair::start();
    let (a, b) = (&pair.a, &pair.b);
    after_subtest_one(&pair);

    remove(a, 1..=50);
    std::thread::sleep(Duration::from_millis(1400));
    remove(a, 51..=150);
    fs::remove_dir(a.folder("docs").join("batch")).unwrap();
    wait_until("a pauses", || list(a).contains("paused"));
    let paused = list(a);
    assert!(
        paused.contains("paused: the delete guard holds local deletes"),
        "{paused}"
    );
    assert!(paused.contains("held-deletes=151"), "{paused}");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(count(b), BATCH, "b deleted files a holds");

    a.ok(&["folder", "resume", "docs"]);
    wait_until("b pauses for incoming deletes", || {
        list(b).contains("paused: the delete guard holds incoming deletes")
    });
    assert_eq!(count(b), BATCH, "b holds all 150 when paused");
    assert!(list(b).contains("held-deletes=150"), "{}", list(b));
}
