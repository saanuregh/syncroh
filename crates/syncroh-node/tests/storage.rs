// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Behaviour tests for folder storage and the scanner, on temp directories.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod storage_support;

use std::cell::Cell;
use std::io::Write;
use std::process::Command;

use storage_support::*;

#[test]
fn symlink_component_cannot_escape() {
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
    let root = local_root();
    symlink(outside.path(), root.path().join("link")).unwrap();
    symlink("..", root.path().join("up")).unwrap();
    let folder = open_local(LocalFs::new(), root.path());

    for target in ["link/evil.txt", "up/evil.txt", "link/new/evil.txt"] {
        let result = replace_file(
            &folder,
            target,
            b"evil",
            T1,
            DiskState::Absent,
            OldFile::Trash,
        );
        assert!(
            matches!(
                result,
                Err(StorageError::Refused {
                    reason: Refusal::SymlinkInPath,
                    ..
                })
            ),
            "{target}: {result:?}"
        );
    }
    assert!(!outside.path().join("evil.txt").exists());
    assert!(!outside.path().join("new").exists());
    assert!(!root.path().parent().unwrap().join("evil.txt").exists());

    assert!(folder.read_range(&path("link/secret.txt"), 0, 100).is_err());
    let trashed = folder.trash(&TrashPlan {
        path: path("link/secret.txt"),
        expected: DiskState::File {
            content: Some(hash(b"secret")),
            size: 6,
            mtime_ns: mtime_of(&outside.path().join("secret.txt")),
            exec: false,
        },
        old: OldFile::Trash,
    });
    assert!(trashed.is_err(), "{trashed:?}");
    assert_eq!(
        fs::read(outside.path().join("secret.txt")).unwrap(),
        b"secret"
    );

    let report = scan_full(&folder);
    let link = found(&report, "link").unwrap();
    assert_eq!(link.kind, Kind::Symlink);
    assert_eq!(
        link.symlink_target.as_deref(),
        Some(outside.path().to_str().unwrap())
    );
    assert!(found(&report, "link/secret.txt").is_none());
    assert_eq!(found(&report, "up").unwrap().kind, Kind::Symlink);
}

#[test]
fn replace_moves_old_to_trash() {
    let root = local_root();
    write_local(root.path(), "docs/report.txt", b"version one", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    let before = expected(&report, "docs/report.txt");

    prepare(&folder, b"version two!");
    let outcome = folder
        .replace(&ReplacePlan {
            record: file_record("docs/report.txt", b"version two!", T2, true),
            expected: before,
            old: OldFile::Trash,
        })
        .unwrap();

    let target = root.path().join("docs/report.txt");
    assert_eq!(fs::read(&target).unwrap(), b"version two!");
    assert_eq!(mtime_of(&target), T2);
    assert_ne!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o100,
        0
    );
    // The fetched content stays for other paths until the node discards it.
    assert!(folder.has_content(&hash(b"version two!")).unwrap());
    folder.discard_content(&hash(b"version two!")).unwrap();
    assert!(!folder.has_content(&hash(b"version two!")).unwrap());

    let id = outcome.trashed.expect("the old file went to the trash");
    let entries = folder.list_trash().unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.id, id);
    assert_eq!(entry.path, path("docs/report.txt"));
    assert_eq!(entry.reason, TrashReason::Replaced);
    assert_eq!(entry.kind, Kind::File);
    assert_eq!(entry.content, Some(hash(b"version one")));
    assert_eq!(entry.size, 11);
    let data = root
        .path()
        .join(".syncroh/trash")
        .join(id.as_str())
        .join("data");
    assert_eq!(fs::read(data).unwrap(), b"version one");

    // A losing local version becomes the conflict copy instead, beside the new file.
    let report = scan_full(&folder);
    let outcome = replace_file(
        &folder,
        "docs/report.txt",
        b"version three",
        T3,
        expected(&report, "docs/report.txt"),
        OldFile::ConflictCopy(path("docs/report (conflict).txt")),
    )
    .unwrap();
    assert_eq!(outcome.trashed, None);
    assert_eq!(fs::read(&target).unwrap(), b"version three");
    assert_eq!(
        fs::read(root.path().join("docs/report (conflict).txt")).unwrap(),
        b"version two!"
    );
    assert_eq!(folder.list_trash().unwrap().len(), 1);
}

#[test]
fn replace_detects_concurrent_edit() {
    let root = local_root();
    write_local(root.path(), "notes.txt", b"planned on this", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let planned = expected(&scan_full(&folder), "notes.txt");
    let target = root.path().join("notes.txt");

    // The user saves a longer version after the scan.
    write_local(root.path(), "notes.txt", b"the user's newer text", T2);
    let result = replace_file(
        &folder,
        "notes.txt",
        b"remote",
        T3,
        planned.clone(),
        OldFile::Trash,
    );
    assert!(is_concurrent(&result), "{result:?}");
    assert_eq!(fs::read(&target).unwrap(), b"the user's newer text");
    assert!(folder.has_content(&hash(b"remote")).unwrap());

    // Same size and mtime as planned: only the hash of the swapped-out file tells.
    write_local(root.path(), "notes.txt", b"PLANNED ON THIS", T1);
    let result = folder.replace(&ReplacePlan {
        record: file_record("notes.txt", b"remote", T3, false),
        expected: planned.clone(),
        old: OldFile::Trash,
    });
    assert!(is_concurrent(&result), "{result:?}");
    assert_eq!(fs::read(&target).unwrap(), b"PLANNED ON THIS");
    assert!(folder.list_trash().unwrap().is_empty());

    let deleted = folder.trash(&TrashPlan {
        path: path("notes.txt"),
        expected: planned,
        old: OldFile::Trash,
    });
    assert!(is_concurrent(&deleted), "{deleted:?}");
    assert_eq!(fs::read(&target).unwrap(), b"PLANNED ON THIS");

    // A file created at a path planned as absent is not overwritten either.
    write_local(root.path(), "fresh.txt", b"user", T1);
    let result = replace_file(
        &folder,
        "fresh.txt",
        b"remote",
        T3,
        DiskState::Absent,
        OldFile::Trash,
    );
    assert!(is_concurrent(&result), "{result:?}");
    assert_eq!(fs::read(root.path().join("fresh.txt")).unwrap(), b"user");
}

#[test]
fn fallback_replace_without_exchange() {
    let root = local_root();
    write_local(root.path(), "photo.jpg", b"old pixels", T1);
    write_local(root.path(), "edited.jpg", b"original", T1);
    let folder = open_local(LocalFs::without_exchange(), root.path());
    let report = scan_full(&folder);

    let outcome = replace_file(
        &folder,
        "photo.jpg",
        b"new pixels!",
        T2,
        expected(&report, "photo.jpg"),
        OldFile::Trash,
    )
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("photo.jpg")).unwrap(),
        b"new pixels!"
    );
    let id = outcome.trashed.unwrap();
    let data = root
        .path()
        .join(".syncroh/trash")
        .join(id.as_str())
        .join("data");
    assert_eq!(fs::read(data).unwrap(), b"old pixels");

    // The same-size edit is found after the old file moved to the trash; it moves back.
    write_local(root.path(), "edited.jpg", b"ORIGINAL", T1);
    let result = replace_file(
        &folder,
        "edited.jpg",
        b"remote",
        T2,
        expected(&report, "edited.jpg"),
        OldFile::Trash,
    );
    assert!(is_concurrent(&result), "{result:?}");
    assert_eq!(
        fs::read(root.path().join("edited.jpg")).unwrap(),
        b"ORIGINAL"
    );
    assert_eq!(folder.list_trash().unwrap().len(), 1);
}

const MOUNT_TEST_INNER: &str = "SYNCROH_MOUNT_TEST_INNER";
const MOUNT_TEST_RAN: &str = "mount test ran inside a user namespace";
const MOUNT_UNAVAILABLE: &str = "mount unavailable in the user namespace";

/// Needs a second filesystem inside the folder: the test re-runs itself under
/// `unshare --user --map-root-user --mount` and mounts a tmpfs there. Without user namespaces
/// it prints why and passes.
#[test]
fn scan_stops_at_mount_boundary() {
    if std::env::var_os(MOUNT_TEST_INNER).is_some() {
        return mount_boundary_inside_namespace();
    }
    let exe = std::env::current_exe().unwrap();
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "--"])
        .arg(exe)
        .args(["--exact", "scan_stops_at_mount_boundary", "--nocapture"])
        .env(MOUNT_TEST_INNER, "1")
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            eprintln!("skipped scan_stops_at_mount_boundary: cannot run unshare: {error}");
            return;
        }
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !text.contains(MOUNT_TEST_RAN) || text.contains(MOUNT_UNAVAILABLE) {
        eprintln!("skipped scan_stops_at_mount_boundary: no second filesystem available:\n{text}");
        return;
    }
    assert!(output.status.success(), "inner test failed:\n{text}");
}

fn mount_boundary_inside_namespace() {
    println!("{MOUNT_TEST_RAN}");
    let root = local_root();
    write_local(root.path(), "kept.txt", b"kept", T1);
    let mount_point = root.path().join("usb");
    fs::create_dir(&mount_point).unwrap();
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "tmpfs"])
        .arg(&mount_point)
        .status();
    if !mounted.is_ok_and(|status| status.success()) {
        println!("{MOUNT_UNAVAILABLE}");
        return;
    }
    write_local(root.path(), "usb/hidden.txt", b"other filesystem", T1);

    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    let paths: Vec<&str> = report
        .result
        .found
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["kept.txt"]);
    assert!(report.skipped.iter().any(|skipped| {
        skipped.disk_name == b"usb" && skipped.reason == SkipReason::MountBoundary
    }));
    assert_eq!(report.result.unknown, [path("usb")]);

    let scoped = scan(
        &folder,
        &ScanScope::Paths(vec![path("usb/hidden.txt")]),
        &ScanOptions::new(&IgnoreRules::new(&[]).unwrap()),
    )
    .unwrap();
    assert!(scoped.result.found.is_empty());
    assert_eq!(scoped.result.unknown, [path("usb/hidden.txt")]);

    let result = replace_file(
        &folder,
        "usb/planted.txt",
        b"x",
        T1,
        DiskState::Absent,
        OldFile::Trash,
    );
    assert!(
        matches!(
            result,
            Err(StorageError::Refused {
                reason: Refusal::CrossesMount,
                ..
            })
        ),
        "{result:?}"
    );
    assert!(!mount_point.join("planted.txt").exists());
    let _ = Command::new("umount").arg(&mount_point).status();
}

#[test]
fn file_changed_during_hash_not_published() {
    let root = local_root();
    let big: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
    write_local(root.path(), "video.raw", &big, T1);
    write_local(root.path(), "steady.txt", b"steady", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let rules = IgnoreRules::new(&[]).unwrap();

    let appended = Cell::new(false);
    let target = root.path().join("video.raw");
    let progress = |file: &NfcPath, _hashed: u64| {
        if file.as_str() == "video.raw" && !appended.replace(true) {
            let mut handle = fs::File::options().append(true).open(&target).unwrap();
            handle.write_all(b"still recording").unwrap();
        }
    };
    let options = ScanOptions {
        progress: &progress,
        ..ScanOptions::new(&rules)
    };
    let report = scan(&folder, &ScanScope::Full, &options).unwrap();

    let video = found(&report, "video.raw").expect("still seen, so not deleted");
    assert_eq!(video.content, None);
    assert_eq!(report.unhashed, [path("video.raw")]);
    assert!(
        report
            .hashed
            .iter()
            .all(|(file, _)| file.as_str() != "video.raw")
    );
    assert_eq!(
        found(&report, "steady.txt").unwrap().content,
        Some(hash(b"steady"))
    );

    // Once it settles, a rescan of the path publishes the final content.
    let rescan = scan(
        &folder,
        &ScanScope::Paths(report.unhashed.clone()),
        &ScanOptions::new(&rules),
    )
    .unwrap();
    let mut final_bytes = big.clone();
    final_bytes.extend_from_slice(b"still recording");
    let video = found(&rescan, "video.raw").unwrap();
    assert_eq!(video.content, Some(hash(&final_bytes)));
    assert_eq!(video.size, final_bytes.len() as u64);
    let outboard = syncroh_node::scan::load_outboard(&folder, &hash(&final_bytes))
        .unwrap()
        .expect("the outboard is stored for transfers");
    assert_eq!(outboard.tree.size(), final_bytes.len() as u64);
}

#[test]
fn trash_restore_roundtrip() {
    let root = local_root();
    write_local(root.path(), "album/song.flac", b"music", T1);
    fs::create_dir(root.path().join("empty")).unwrap();
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);

    let outcome = folder
        .trash(&TrashPlan {
            path: path("album/song.flac"),
            expected: expected(&report, "album/song.flac"),
            old: OldFile::Trash,
        })
        .unwrap();
    let id = outcome.trashed.unwrap();
    let song = root.path().join("album/song.flac");
    assert!(!song.exists());
    let entries = folder.list_trash().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].reason, TrashReason::Deleted);
    assert_eq!(entries[0].path, path("album/song.flac"));

    fs::remove_dir(root.path().join("album")).unwrap();
    assert_eq!(folder.restore(&id).unwrap(), path("album/song.flac"));
    assert_eq!(fs::read(&song).unwrap(), b"music");
    assert_eq!(mtime_of(&song), T1);
    assert!(folder.list_trash().unwrap().is_empty());

    // Restoring never overwrites what is at the path now.
    let report = scan_full(&folder);
    let id = folder
        .trash(&TrashPlan {
            path: path("album/song.flac"),
            expected: expected(&report, "album/song.flac"),
            old: OldFile::Trash,
        })
        .unwrap()
        .trashed
        .unwrap();
    write_local(root.path(), "album/song.flac", b"re-recorded", T2);
    let result = folder.restore(&id);
    assert!(
        matches!(
            result,
            Err(StorageError::Refused {
                reason: Refusal::Occupied,
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(fs::read(&song).unwrap(), b"re-recorded");

    // An empty directory goes and comes back the same way.
    let dir_id = folder
        .trash(&TrashPlan {
            path: path("empty"),
            expected: DiskState::Dir,
            old: OldFile::Trash,
        })
        .unwrap()
        .trashed
        .unwrap();
    assert!(!root.path().join("empty").exists());
    folder.restore(&dir_id).unwrap();
    assert!(root.path().join("empty").is_dir());

    // Entries are purged after `trash_days`, not before.
    let now = now_s();
    assert_eq!(folder.purge_trash(now + 29 * DAY_S, 30).unwrap().purged, 0);
    assert_eq!(folder.list_trash().unwrap().len(), 1);
    assert_eq!(folder.purge_trash(now + 31 * DAY_S, 30).unwrap().purged, 1);
    assert!(folder.list_trash().unwrap().is_empty());
    assert_eq!(
        fs::read_dir(root.path().join(".syncroh/trash"))
            .unwrap()
            .count(),
        0
    );
    assert!(syncroh_node::storage::TrashId::parse("../../etc").is_none());
}

#[test]
fn memfs_and_localfs_agree() {
    let local = run_script(&Fixture::Local(TempDir::new().unwrap()));
    let memory = run_script(&Fixture::Memory(MemFs::new(), PathBuf::from("/folder")));
    assert_eq!(local, memory);
    let expected_outcomes = [
        "ok trashed=true",
        "ok trashed=true",
        "ok trashed=false",
        "ok trashed=true",
        "concurrent a.txt",
        "refused a.txt ConflictCopyExists",
        "ok trashed=false",
    ];
    let outcomes: Vec<&str> = local
        .iter()
        .filter(|line| {
            line.starts_with("ok ") || line.starts_with("concurrent") || line.starts_with("refused")
        })
        .map(String::as_str)
        .collect();
    assert_eq!(outcomes, expected_outcomes, "{local:#?}");
}
