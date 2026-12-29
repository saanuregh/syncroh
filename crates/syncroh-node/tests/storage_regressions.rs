// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Regression tests for storage and scanner safety and upkeep: concurrent chmod, unseen
//! paths, directory-only ignore patterns, temp cleanup and outboard removal.

mod storage_support;

use storage_support::*;

#[cfg(unix)]
#[test]
fn replace_detects_concurrent_chmod() {
    let root = local_root();
    write_local(root.path(), "tool.sh", b"echo hi", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let planned = expected(&scan_full(&folder), "tool.sh");
    let target = root.path().join("tool.sh");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

    let replaced = replace_file(
        &folder,
        "tool.sh",
        b"remote",
        T2,
        planned.clone(),
        OldFile::Trash,
    );
    assert!(is_concurrent(&replaced), "{replaced:?}");
    let metadata = folder.set_metadata(&MetadataPlan {
        path: path("tool.sh"),
        expected: planned.clone(),
        mtime_ns: T3,
        exec: false,
    });
    assert!(is_concurrent(&metadata), "{metadata:?}");
    let deleted = folder.trash(&TrashPlan {
        path: path("tool.sh"),
        expected: planned,
        old: OldFile::Trash,
    });
    assert!(is_concurrent(&deleted), "{deleted:?}");
    assert_eq!(fs::read(&target).unwrap(), b"echo hi");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(folder.list_trash().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn scan_reports_unseen_paths_as_unknown() {
    let root = local_root();
    write_local(root.path(), "locked/inside.txt", b"private", T1);
    write_local(root.path(), "caf\u{e9}.txt", b"composed", T1);
    write_local(root.path(), "cafe\u{301}.txt", b"decomposed", T1);
    write_local(root.path(), "plain.txt", b"plain", T1);
    let locked = root.path().join("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    let readable_anyway = fs::read_dir(&locked).is_ok();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

    // APFS keeps both spellings as one file, so there is no twin to report.
    let mut unknown = if cfg!(target_vendor = "apple") {
        Vec::new()
    } else {
        vec![path("caf\u{e9}.txt")]
    };
    if !readable_anyway {
        unknown.push(path("locked"));
    }
    unknown.sort();
    assert_eq!(report.result.unknown, unknown);
    assert!(found(&report, "plain.txt").is_some());
    assert!(found(&report, "locked").is_some());
    assert!(found(&report, "locked/inside.txt").is_none() || readable_anyway);
}

#[test]
fn ignore_matcher_uses_entry_kind() {
    let rules = IgnoreRules::new(&["build/".to_owned()]).unwrap();
    let matcher = rules.matcher();
    assert!(matcher.matches(&path("build"), Kind::Dir));
    assert!(!matcher.matches(&path("build"), Kind::File));
    assert!(matcher.matches(&path("build/out.o"), Kind::File));

    let root = local_root();
    write_local(root.path(), "src/build", b"a file named build", T1);
    write_local(root.path(), "build/out.o", b"object", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan(&folder, &ScanScope::Full, &ScanOptions::new(&rules)).unwrap();
    let paths: Vec<&str> = report
        .result
        .found
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["src", "src/build"]);
}

#[test]
fn open_removes_day_old_temp_entries() {
    let root = local_root();
    let folder = open_local(LocalFs::new(), root.path());
    let mut temp = folder.create_temp().unwrap();
    temp.write_at(0, b"partial transfer").unwrap();
    let tmp = root.path().join(".syncroh/tmp");
    let names = || -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&tmp)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    assert_eq!(folder.clean_temp(now_s()).unwrap(), 0);
    assert_eq!(names().len(), 2, "{:?}", names());
    assert_eq!(folder.clean_temp(now_s() + 2 * DAY_S).unwrap(), 1);
    assert_eq!(names(), ["case-probe"]);
}

#[test]
fn full_scan_drops_outboards_of_gone_content() {
    let root = local_root();
    write_local(root.path(), "kept.txt", b"kept", T1);
    write_local(root.path(), "gone.txt", b"gone", T1);
    let folder = open_local(LocalFs::new(), root.path());
    scan_full(&folder);
    let outboard = |bytes: &[u8]| folder.load_outboard(&hash(bytes)).unwrap().is_some();
    assert!(outboard(b"kept") && outboard(b"gone"));

    fs::remove_file(root.path().join("gone.txt")).unwrap();
    let outboard_file = |bytes: &[u8]| {
        root.path()
            .join(".syncroh/outboard")
            .join(hex(&hash(bytes)))
    };
    // Written long before the next scan, as an outboard of content deleted since would be.
    fs::File::options()
        .write(true)
        .open(outboard_file(b"gone"))
        .unwrap()
        .set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(T1 as u64),
        )
        .unwrap();
    let rules = IgnoreRules::new(&[]).unwrap();
    let scope = ScanScope::Paths(vec![path("gone.txt")]);
    scan(&folder, &scope, &ScanOptions::new(&rules)).unwrap();
    assert!(outboard(b"gone"), "only a full scan knows all content");
    // An outboard written as the scan starts, as a step that puts content in place behind the
    // scan's listing writes one, is kept.
    folder.save_outboard(&hash(b"fresh"), b"any").unwrap();
    scan_full(&folder);
    assert!(outboard(b"kept"));
    assert!(!outboard(b"gone"));
    assert!(outboard_file(b"fresh").exists());
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn replace_refuses_tampered_prepared_content() {
    let root = local_root();
    let folder = open_local(LocalFs::new(), root.path());
    let wanted = b"remote bytes";
    let forged = root
        .path()
        .join(".syncroh/tmp")
        .join(format!("content-{}", hex(&hash(wanted))));
    fs::write(&forged, b"forged bytes").unwrap();
    let result = folder.replace(&ReplacePlan {
        record: file_record("x.txt", wanted, T1, false),
        expected: DiskState::Absent,
        old: OldFile::Trash,
    });
    assert!(
        matches!(result, Err(StorageError::ContentMissing { .. })),
        "{result:?}"
    );
    assert!(!root.path().join("x.txt").exists());
}

#[test]
fn failed_replace_creates_no_parents() {
    let root = local_root();
    let folder = open_local(LocalFs::new(), root.path());
    let result = folder.replace(&ReplacePlan {
        record: file_record("new/deep/x.txt", b"never fetched", T1, false),
        expected: DiskState::Absent,
        old: OldFile::Trash,
    });
    assert!(
        matches!(result, Err(StorageError::ContentMissing { .. })),
        "{result:?}"
    );
    assert!(!root.path().join("new").exists());
}

fn file_id(file: &Path) -> u64 {
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::ino(&fs::metadata(file).unwrap());
    #[cfg(windows)]
    syncroh_windows::fs::stat(&fs::File::open(file).unwrap())
        .unwrap()
        .id
}

/// A crash between staging and the exchange, or between the exchange and the final
/// metadata, leaves unfinished trash entries; opening the folder settles them from what
/// their `data` holds, never from what was expected.
#[test]
fn unfinished_trash_entries_are_settled_on_open() {
    let root = local_root();
    write_local(root.path(), "a.txt", b"the exchanged new content", T1);
    open_local(LocalFs::new(), root.path());
    let trash = root.path().join(".syncroh/trash");
    let pending = |id: &str, data: &[u8], staged: bool| {
        let dir = trash.join(id);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("data"), data).unwrap();
        let mut meta = format!(
            "syncroh-trash 1\npath=a.txt\ntrashed_at_s=100\nreason=replaced\nkind=file\nsize=3\nmtime_ns=0\ncontent={}\nstate=pending\n",
            hex(&hash(b"old"))
        );
        if staged {
            let ino = file_id(&dir.join("data"));
            meta.push_str(&format!("staged_ino={ino}\n"));
        }
        fs::write(dir.join("meta"), meta).unwrap();
    };
    pending("100-1-1-1", b"what was really there", false);
    pending("100-1-1-2", b"the new content, never exchanged", true);
    let folder = open_local(LocalFs::new(), root.path());

    let entries = folder.list_trash().unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].id.as_str(), "100-1-1-1");
    assert_eq!(entries[0].content, Some(hash(b"what was really there")));
    assert_eq!(entries[0].size, 21);
    assert!(!trash.join("100-1-1-2").exists());
}

#[test]
#[cfg_attr(
    target_vendor = "apple",
    ignore = "APFS keeps both spellings as one directory"
)]
fn scoped_scan_of_a_twin_directory_is_unknown() {
    let root = local_root();
    write_local(
        root.path(),
        "cafe\u{301}/x.txt",
        b"in the decomposed one",
        T1,
    );
    write_local(
        root.path(),
        "caf\u{e9}/other.txt",
        b"in the composed one",
        T1,
    );
    let folder = open_local(LocalFs::new(), root.path());
    let rules = IgnoreRules::new(&[]).unwrap();
    let scope = ScanScope::Paths(vec![path("caf\u{e9}/x.txt")]);
    let report = scan(&folder, &scope, &ScanOptions::new(&rules)).unwrap();
    assert!(report.result.found.is_empty(), "{report:?}");
    assert_eq!(report.result.unknown, [path("caf\u{e9}/x.txt")]);
}

#[cfg(unix)]
#[test]
fn purge_continues_past_an_entry_it_cannot_remove() {
    let root = local_root();
    write_local(root.path(), "a.txt", b"a", T1);
    write_local(root.path(), "b.txt", b"b", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    let mut ids = Vec::new();
    for name in ["a.txt", "b.txt"] {
        let outcome = folder
            .trash(&TrashPlan {
                path: path(name),
                expected: expected(&report, name),
                old: OldFile::Trash,
            })
            .unwrap();
        ids.push(outcome.trashed.unwrap());
    }
    // The first entry's directory loses write permission, so its files cannot be removed.
    let stuck = root.path().join(".syncroh/trash").join(ids[0].as_str());
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
    let outcome = folder.purge_trash(now_s() + 31 * DAY_S, 30).unwrap();
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o755)).unwrap();
    if fs::metadata(&stuck).is_ok() && outcome.failed.is_empty() {
        eprintln!("skipped: running with permissions that ignore the mode bits");
        return;
    }
    assert_eq!(outcome.purged, 1);
    assert_eq!(outcome.failed.len(), 1);
    assert_eq!(outcome.failed[0].0, ids[0]);
}

/// The next scan request for more than the files in `written`, which the test wrote before:
/// macOS may report one write twice, the second time after the debounce window.
async fn next_scope(
    scopes: &mut tokio::sync::mpsc::UnboundedReceiver<ScanScope>,
    written: &[NfcPath],
) -> ScanScope {
    let next = async {
        loop {
            match scopes.recv().await.unwrap() {
                ScanScope::Paths(mut paths) => {
                    paths.retain(|path| !written.contains(path));
                    if !paths.is_empty() {
                        return ScanScope::Paths(paths);
                    }
                }
                ScanScope::Full => return ScanScope::Full,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), next)
        .await
        .expect("a scan request")
}

#[tokio::test(flavor = "multi_thread")]
async fn watcher_ignores_symlinks_and_sees_marker_removal() {
    use syncroh_node::scan::{FolderWatcher, WatchSettings};
    let root = local_root();
    let outside = TempDir::new().unwrap();
    fs::create_dir(outside.path().join("deep")).unwrap();
    #[cfg(unix)]
    symlink(outside.path(), root.path().join("link")).unwrap();
    let settings = WatchSettings {
        debounce: Duration::from_millis(200),
        full_rescan_every: Duration::from_secs(3600),
        ..WatchSettings::default()
    };
    let (_watcher, mut scopes) = FolderWatcher::start(root.path(), settings).unwrap();
    // Wait for a post-start probe file to come through the watcher so macOS FSEvents flushes
    // pre-start creations (`.syncroh`, `link`) before we test the symlink below.
    let mut probe = path("ready-0.txt");
    let mut written = vec![probe.clone()];
    fs::write(root.path().join(probe.as_str()), b"ready").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let scope = tokio::time::timeout(left, scopes.recv())
            .await
            .expect("watcher settled on probe")
            .unwrap();
        match scope {
            ScanScope::Paths(paths) if paths.contains(&probe) => break,
            ScanScope::Paths(_) => continue,
            ScanScope::Full => {
                // A pre-start `.syncroh` event in the same debounce window turns the batch into
                // `Full`; write a fresh probe name so an earlier probe cannot break early.
                probe = path(&format!("ready-{}.txt", written.len()));
                written.push(probe.clone());
                fs::write(root.path().join(probe.as_str()), b"ready").unwrap();
            }
        }
    }
    fs::write(outside.path().join("deep/f"), b"outside").unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    fs::write(root.path().join("inside.txt"), b"inside").unwrap();
    let inside = path("inside.txt");
    assert_eq!(
        next_scope(&mut scopes, &written).await,
        ScanScope::Paths(vec![inside.clone()])
    );
    written.push(inside);

    fs::remove_dir_all(root.path().join(".syncroh")).unwrap();
    assert_eq!(next_scope(&mut scopes, &written).await, ScanScope::Full);
}

/// One fetched content serves several replaces, each with its own mode bits, and stays in
/// `.syncroh/tmp` until the node discards it.
#[test]
fn one_prepared_content_serves_several_replaces() {
    let root = local_root();
    let folder = open_local(LocalFs::new(), root.path());
    let bytes = b"shared bytes";
    prepare(&folder, bytes);
    for (name, exec) in [("a.txt", false), ("b.sh", true), ("c.txt", false)] {
        folder
            .replace(&ReplacePlan {
                record: file_record(name, bytes, T1, exec),
                expected: DiskState::Absent,
                old: OldFile::Trash,
            })
            .unwrap();
        #[cfg(unix)]
        {
            let metadata = fs::metadata(root.path().join(name)).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o100 != 0, exec, "{name}");
        }
        assert_eq!(mtime_of(&root.path().join(name)), T1);
    }
    let content = root
        .path()
        .join(".syncroh/tmp")
        .join(format!("content-{}", hex(&hash(bytes))));
    assert!(content.exists());
    folder.discard_content(&hash(bytes)).unwrap();
    assert!(!content.exists());
}

/// The parent of every directory a replace creates is synced, deepest first, before the
/// step reports success (decision 16).
#[test]
fn replace_syncs_the_parents_of_created_directories() {
    let fs = MemFs::new();
    let root = std::path::PathBuf::from("/mem/sync");
    fs.user_create_dir(&root, ".syncroh").unwrap();
    let folder = fs.open_folder(&root, FolderSettings::default()).unwrap();
    prepare(&folder, b"deep");
    let before = fs.synced_dirs(&root).len();
    folder
        .replace(&ReplacePlan {
            record: file_record("a/b/c.txt", b"deep", T1, false),
            expected: DiskState::Absent,
            old: OldFile::Trash,
        })
        .unwrap();
    let synced: Vec<String> = fs.synced_dirs(&root)[before..]
        .iter()
        .map(|dir| String::from_utf8_lossy(dir).into_owned())
        .collect();
    assert_eq!(synced, ["a", "", "a/b"]);
}

#[test]
fn replace_refuses_content_changed_before_staging_in_memory() {
    let fs = MemFs::new();
    let root = PathBuf::from("/folder");
    fs.user_create_dir(&root, ".syncroh").unwrap();
    let folder = fs.open_folder(&root, FolderSettings::default()).unwrap();
    let wanted = b"remote bytes";
    prepare(&folder, wanted);
    let ready = format!(".syncroh/tmp/content-{}", hex(&hash(wanted)));
    fs.user_write(&root, &ready, b"forged bytes", T1).unwrap();
    let result = folder.replace(&ReplacePlan {
        record: file_record("x.txt", wanted, T1, false),
        expected: DiskState::Absent,
        old: OldFile::Trash,
    });
    assert!(
        matches!(result, Err(StorageError::ContentMissing { .. })),
        "{result:?}"
    );
    assert_eq!(fs.user_read(&root, "x.txt"), None);
}

/// Without atomic exchange the old file is already in the trash when the new one moves to the
/// path. If that move fails, the old file goes back: an empty path would be published as the
/// user's delete by the next scan. One that cannot go back stays in the trash.
#[test]
fn a_failed_rename_into_place_restores_the_old_file() {
    let fs = MemFs::new().without_exchange();
    let root = Path::new("/folder");
    fs.user_create_dir(root, ".syncroh").unwrap();
    fs.user_write(root, "notes.txt", b"old text", T1).unwrap();
    let folder = fs.open_folder(root, FolderSettings::default()).unwrap();
    let planned = expected(&scan_full(&folder), "notes.txt");
    let replace = || {
        replace_file(
            &folder,
            "notes.txt",
            b"new text!",
            T2,
            planned.clone(),
            OldFile::Trash,
        )
    };
    let failed_with = |result: Result<StepOutcome, StorageError>, wanted: std::io::ErrorKind| {
        let Err(StorageError::Io { source, .. }) = &result else {
            panic!("{result:?}");
        };
        assert_eq!(source.kind(), wanted);
    };

    // The new file cannot move into place.
    fs.fail_next_rename(root, "notes.txt", std::io::ErrorKind::StorageFull);
    failed_with(replace(), std::io::ErrorKind::StorageFull);
    assert_eq!(
        fs.user_read(root, "notes.txt").as_deref(),
        Some(&b"old text"[..])
    );
    assert!(folder.list_trash().unwrap().is_empty());
    // Deleting a file goes through the same trash entry.
    fs.fail_next_rename(root, "/meta", std::io::ErrorKind::StorageFull);
    let deleted = folder.trash(&TrashPlan {
        path: path("notes.txt"),
        expected: planned.clone(),
        old: OldFile::Trash,
    });
    failed_with(deleted, std::io::ErrorKind::StorageFull);
    assert_eq!(
        fs.user_read(root, "notes.txt").as_deref(),
        Some(&b"old text"[..])
    );

    // The path was taken before the old file could go back: it stays in the trash.
    fs.fail_next_rename(root, "notes.txt", std::io::ErrorKind::StorageFull);
    fs.fail_next_rename(root, "notes.txt", std::io::ErrorKind::AlreadyExists);
    failed_with(replace(), std::io::ErrorKind::StorageFull);
    let trash = folder.list_trash().unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].content, Some(hash(b"old text")));
}

/// Without an atomic exchange a replace moves the old file to the trash first. A daemon killed
/// then would find the path empty at its next start, and publish that as a delete.
#[test]
fn a_replace_cut_off_between_its_renames_is_undone_on_open() {
    let root = local_root();
    write_local(root.path(), "docs/a.txt", b"old text", T1);
    write_local(root.path(), "b.txt", b"old b", T1);
    open_local(LocalFs::new(), root.path());
    let cut_off = |id: &str, name: &str, content: &[u8], reason: &str| {
        let entry = root.path().join(".syncroh/trash").join(id);
        fs::create_dir(&entry).unwrap();
        let hex: String = hash(content).iter().map(|b| format!("{b:02x}")).collect();
        let size = content.len();
        let meta = format!(
            "syncroh-trash 1\npath={name}\ntrashed_at_s=100\nreason={reason}\nkind=file\n\
             size={size}\nmtime_ns={T1}\ncontent={hex}\nstate=pending\n"
        );
        fs::write(entry.join("meta"), meta).unwrap();
        fs::rename(root.path().join(name), entry.join("data")).unwrap();
    };
    cut_off("100-1-1-1", "docs/a.txt", b"old text", "replaced");
    cut_off("100-1-1-2", "b.txt", b"old b", "deleted");

    let folder = open_local(LocalFs::new(), root.path());
    let file = root.path().join("docs/a.txt");
    assert_eq!(fs::read(&file).unwrap(), b"old text");
    assert_eq!(mtime_of(&file), T1);
    // A delete was wanted, so it stays done.
    let trash = folder.list_trash().unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].path, path("b.txt"));
    assert!(!root.path().join("b.txt").exists());

    // The new file had arrived: it stays, and the old one is in the trash.
    cut_off("100-1-1-3", "docs/a.txt", b"old text", "replaced");
    write_local(root.path(), "docs/a.txt", b"new text!", T2);
    let folder = open_local(LocalFs::new(), root.path());
    assert_eq!(fs::read(&file).unwrap(), b"new text!");
    assert_eq!(folder.list_trash().unwrap().len(), 2);
}

/// One directory this user cannot read must not keep the rest of a batch of changes unseen.
#[cfg(unix)]
#[test]
fn an_unreadable_directory_hides_only_its_own_paths() {
    let root = local_root();
    write_local(root.path(), "private/x.txt", b"x", T1);
    write_local(root.path(), "open.txt", b"open", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let private = root.path().join("private");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&private).is_ok() {
        return; // root reads everything
    }
    let rules = IgnoreRules::new(&[]).unwrap();
    let paths = ScanScope::Paths(vec![path("open.txt"), path("private/x.txt")]);
    let report = scan(&folder, &paths, &ScanOptions::new(&rules));
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let report = report.unwrap();
    assert!(found(&report, "open.txt").is_some());
    assert!(
        report.result.unknown.contains(&path("private/x.txt")),
        "{:?}",
        report.result
    );
}
