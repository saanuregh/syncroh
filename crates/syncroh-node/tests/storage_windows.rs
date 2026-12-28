// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What only Windows does to a folder: files other programs keep to themselves, junctions, names
//! the Win32 layer changes, read-only files, and a process killed during a replace.

#![cfg(windows)]

mod storage_support;

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::process::Command;
use std::time::Instant;

use storage_support::*;

const FILE_SHARE_READ: u32 = 1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 2;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// `file` as a path the Win32 layer passes on unchanged, whatever its name and length.
fn verbatim(root: &TempDir, rel: &str) -> PathBuf {
    let mut full = fs::canonicalize(root.path()).unwrap();
    for part in rel.split('/') {
        full.push(part);
    }
    full
}

/// Opens a file as programs do that let others read it at most.
fn hold(file: &Path, share: u32) -> fs::File {
    fs::File::options()
        .read(true)
        .share_mode(share)
        .open(file)
        .unwrap()
}

/// Makes `link` a junction to `target`; false where that is not possible.
fn junction(link: &Path, target: &Path) -> bool {
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    let is_link = fs::symlink_metadata(link)
        .is_ok_and(|meta| meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0);
    if !is_link {
        skip(&format!("mklink made no junction: {made:?}"));
    }
    is_link
}

/// These tests also run under Wine, started with `WINEPREFIX` set, where the disk is not NTFS.
fn under_wine() -> bool {
    std::env::var_os("WINEPREFIX").is_some()
}

/// Skips the rest of a test because of `why`, which only Wine may be the cause of.
fn skip(why: &str) {
    assert!(under_wine(), "{why}");
    eprintln!("skipped: {why}");
}

fn names_in(dir: &Path) -> Vec<OsString> {
    let entries = fs::read_dir(dir).unwrap();
    entries.map(|entry| entry.unwrap().file_name()).collect()
}

fn scan_paths(folder: &FolderHandle, paths: &[&str]) -> ScanReport {
    let rules = IgnoreRules::new(&[]).unwrap();
    let scope = ScanScope::Paths(paths.iter().map(|text| path(text)).collect());
    scan(folder, &scope, &ScanOptions::new(&rules)).unwrap()
}

fn trash_plan(text: &str, expected: DiskState) -> TrashPlan {
    TrashPlan {
        path: path(text),
        expected,
        old: OldFile::Trash,
    }
}

#[test]
fn the_marker_is_hidden_and_made_once() {
    let root = TempDir::new().unwrap();
    for _ in 0..2 {
        LocalFs::create_marker(root.path()).unwrap();
    }
    let marker = fs::metadata(root.path().join(".syncroh")).unwrap();
    assert!(marker.is_dir());
    assert_ne!(marker.file_attributes() & FILE_ATTRIBUTE_HIDDEN, 0);
    let missing = LocalFs::create_marker(&root.path().join("missing"));
    assert!(
        matches!(missing, Err(StorageError::MarkerMissing { .. })),
        "{missing:?}"
    );
    assert!(!root.path().join("missing").exists());
}

/// A program that does not share deleting stops a replace, which then changes nothing; once it
/// closes the file, or within the time a replace waits, the step works.
#[test]
fn a_file_in_use_is_replaced_once_it_is_free() {
    let root = local_root();
    write_local(root.path(), "report.docx", b"draft one", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let planned = expected(&scan_full(&folder), "report.docx");
    let file = root.path().join("report.docx");
    let replace = || {
        replace_file(
            &folder,
            "report.docx",
            b"draft two!",
            T2,
            planned.clone(),
            OldFile::Trash,
        )
    };

    let held = hold(&file, FILE_SHARE_READ);
    let started = Instant::now();
    let refused = replace();
    let waited = started.elapsed();
    assert!(
        matches!(&refused, Err(StorageError::Io { source, .. }) if source.raw_os_error() == Some(32)),
        "{refused:?}"
    );
    assert!(waited >= Duration::from_secs(1), "gave up after {waited:?}");
    assert_eq!(fs::read(&file).unwrap(), b"draft one");
    assert_eq!(mtime_of(&file), T1);
    let deleted = folder.trash(&trash_plan("report.docx", planned.clone()));
    assert!(deleted.is_err(), "{deleted:?}");
    assert_eq!(fs::read(&file).unwrap(), b"draft one");
    assert!(folder.list_trash().unwrap().is_empty());
    let trash = root.path().join(".syncroh/trash");
    assert_eq!(fs::read_dir(&trash).unwrap().count(), 0);

    // Freed while the replace waits.
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
    });
    let outcome = replace().unwrap();
    release.join().unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"draft two!");
    let entries = folder.list_trash().unwrap();
    assert_eq!(Some(&entries[0].id), outcome.trashed.as_ref());
    assert_eq!(entries[0].content, Some(hash(b"draft one")));
}

/// A file nobody else may read is still there: it is hashed later and never reported as gone.
#[test]
fn a_file_kept_from_reading_is_still_changing() {
    let root = local_root();
    write_local(root.path(), "mail.pst", b"letters", T1);
    write_local(root.path(), "other.txt", b"other", T1);
    let folder = open_local(LocalFs::new(), root.path());

    let held = hold(&root.path().join("mail.pst"), 0);
    for report in [scan_full(&folder), scan_paths(&folder, &["mail.pst"])] {
        let mail = found(&report, "mail.pst").expect("seen, so not deleted");
        assert_eq!((mail.size, mail.content), (7, None));
        assert_eq!(report.unhashed, [path("mail.pst")]);
        assert_eq!(report.skipped, []);
    }
    drop(held);
    let report = scan_paths(&folder, &["mail.pst"]);
    assert_eq!(
        found(&report, "mail.pst").unwrap().content,
        Some(hash(b"letters"))
    );
}

#[test]
fn a_junction_is_a_boundary() {
    let outside = TempDir::new().unwrap();
    write_local(outside.path(), "secret.txt", b"secret", T1);
    let root = local_root();
    write_local(root.path(), "kept.txt", b"kept", T1);
    if !junction(&root.path().join("link"), outside.path()) {
        return;
    }
    let folder = open_local(LocalFs::new(), root.path());

    let report = scan_full(&folder);
    let paths: Vec<&str> = report
        .result
        .found
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["kept.txt"]);
    assert_eq!(report.result.unknown, [path("link")]);
    assert!(report.skipped.iter().any(|skipped| {
        skipped.disk_name == b"link" && skipped.reason == SkipReason::MountBoundary
    }));
    let inside = scan_paths(&folder, &["link/secret.txt"]);
    assert_eq!(inside.result.unknown, [path("link/secret.txt")]);

    let crosses = |result: Result<StepOutcome, StorageError>| {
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
    };
    let absent = DiskState::Absent;
    crosses(replace_file(
        &folder,
        "link/planted.txt",
        b"x",
        T1,
        absent,
        OldFile::Trash,
    ));
    crosses(folder.trash(&trash_plan("link", DiskState::Dir)));
    crosses(folder.trash(&trash_plan(
        "link/secret.txt",
        DiskState::File {
            content: Some(hash(b"secret")),
            size: 6,
            mtime_ns: T1,
            exec: false,
        },
    )));
    assert!(folder.read_range(&path("link/secret.txt"), 0, 9).is_err());
    assert_eq!(names_in(outside.path()), ["secret.txt"]);
    assert_eq!(
        fs::read(root.path().join("link/secret.txt")).unwrap(),
        b"secret"
    );
}

/// Symlinks that exist are scanned and moved as links and never followed.
#[test]
fn an_existing_symlink_is_never_followed() {
    let outside = TempDir::new().unwrap();
    write_local(outside.path(), "secret.txt", b"secret", T1);
    let root = local_root();
    write_local(root.path(), "docs/a.txt", b"text", T1);
    let links = [
        std::os::windows::fs::symlink_file(r"docs\a.txt", root.path().join("file-link")),
        std::os::windows::fs::symlink_dir(outside.path(), root.path().join("dir-link")),
    ];
    if let Some(error) = links.into_iter().find_map(Result::err) {
        // Without Developer Mode only administrators may make links.
        eprintln!("skipped: no symlinks for this user: {error}");
        return;
    }
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    let link = found(&report, "file-link").unwrap();
    assert_eq!(link.kind, Kind::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some("docs/a.txt"));
    assert_eq!(found(&report, "dir-link").unwrap().kind, Kind::Symlink);
    assert!(found(&report, "dir-link/secret.txt").is_none());

    let absent = DiskState::Absent;
    let result = replace_file(
        &folder,
        "dir-link/planted.txt",
        b"x",
        T1,
        absent,
        OldFile::Trash,
    );
    let through_link = Refusal::SymlinkInPath;
    assert!(
        matches!(result, Err(StorageError::Refused { reason, .. }) if reason == through_link),
        "{result:?}"
    );
    for name in ["file-link", "dir-link"] {
        let plan = trash_plan(name, expected(&report, name));
        let id = folder.trash(&plan).unwrap().trashed.unwrap();
        assert!(fs::symlink_metadata(root.path().join(name)).is_err());
        folder.restore(&id).unwrap();
        assert!(root.path().join(name).is_symlink());
        folder.trash(&plan).unwrap();
    }
    let purged = folder.purge_trash(now_s() + 31 * DAY_S, 30).unwrap();
    assert_eq!((purged.purged, purged.failed.len()), (2, 0), "{purged:?}");
    assert_eq!(names_in(outside.path()), ["secret.txt"]);
    assert_eq!(fs::read(root.path().join("docs/a.txt")).unwrap(), b"text");
}

/// Names the Win32 layer would change or take for a device are files like any other: they are
/// scanned, and moved without touching the file of the changed name.
#[test]
fn unusual_names_are_taken_literally() {
    let root = local_root();
    write_local(root.path(), "note", b"plain", T1);
    let names = ["note.", "note ", "aux.txt", "nul"];
    for name in names {
        fs::write(verbatim(&root, name), name).unwrap();
    }
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    assert_eq!(
        found(&report, "note").unwrap().content,
        Some(hash(b"plain"))
    );
    for name in names {
        let content = Some(hash(name.as_bytes()));
        assert_eq!(found(&report, name).unwrap().content, content, "{name:?}");
        let plan = trash_plan(name, expected(&report, name));
        let id = folder.trash(&plan).unwrap().trashed.unwrap();
        assert!(!verbatim(&root, name).exists(), "{name:?}");
        assert_eq!(folder.restore(&id).unwrap(), path(name));
        assert_eq!(fs::read(verbatim(&root, name)).unwrap(), name.as_bytes());
    }
    assert_eq!(fs::read(root.path().join("note")).unwrap(), b"plain");
    // The planner writes none of them, because the folder says so.
    assert!(folder.target().windows_names);
}

/// `name:stream` would be a hidden part of another file, not a file.
#[test]
fn stream_names_are_refused() {
    let root = local_root();
    write_local(root.path(), "a.txt", b"visible", T1);
    fs::write(root.path().join("a.txt:hidden"), b"stream").unwrap();
    if names_in(root.path()).contains(&"a.txt:hidden".into()) {
        fs::remove_file(root.path().join("a.txt:hidden")).unwrap();
        skip("the filesystem has no streams");
    }
    let folder = open_local(LocalFs::new(), root.path());
    for name in ["a.txt:hidden", "a.txt::$DATA", "a.txt:new", "sub\\b.txt"] {
        let absent = DiskState::Absent;
        let result = replace_file(&folder, name, b"evil", T1, absent, OldFile::Trash);
        assert!(result.is_err(), "{name}: {result:?}");
        assert!(folder.read_range(&path(name), 0, 9).is_err(), "{name}");
        let report = scan_paths(&folder, &[name]);
        assert_eq!(report.result.found, [], "{name}");
    }
    assert_eq!(fs::read(root.path().join("a.txt")).unwrap(), b"visible");
    assert!(!root.path().join("sub").exists());
}

#[test]
fn a_case_only_rename_is_the_same_file() {
    let root = local_root();
    write_local(root.path(), "readme.txt", b"text", T1);
    let folder = open_local(LocalFs::new(), root.path());
    let before = expected(&scan_full(&folder), "readme.txt");
    assert!(folder.target().case_insensitive);

    fs::rename(
        root.path().join("readme.txt"),
        root.path().join("README.txt"),
    )
    .unwrap();
    if !names_in(root.path()).contains(&"README.txt".into()) {
        return skip("the filesystem ignores a rename that changes only the case");
    }
    let report = scan_full(&folder);
    assert!(found(&report, "readme.txt").is_none());
    assert_eq!(
        found(&report, "README.txt").unwrap().content,
        Some(hash(b"text"))
    );
    // Deleting or replacing the old name must not take the file under its new one.
    let deleted = folder.trash(&trash_plan("readme.txt", before));
    assert!(is_concurrent(&deleted), "{deleted:?}");
    let absent = DiskState::Absent;
    let created = replace_file(&folder, "readme.txt", b"other", T2, absent, OldFile::Trash);
    assert!(is_concurrent(&created), "{created:?}");
    assert_eq!(fs::read(root.path().join("README.txt")).unwrap(), b"text");

    // The delete and the create another device publishes for the same rename.
    let plan = trash_plan("README.txt", expected(&report, "README.txt"));
    folder.trash(&plan).unwrap();
    replace_file(
        &folder,
        "ReadMe.txt",
        b"text",
        T1,
        DiskState::Absent,
        OldFile::Trash,
    )
    .unwrap();
    assert!(found(&scan_full(&folder), "ReadMe.txt").is_some());
}

#[test]
fn paths_longer_than_max_path_work() {
    let root = local_root();
    let folder = open_local(LocalFs::new(), root.path());
    let deep = format!("{}/file.txt", vec!["d".repeat(100); 6].join("/"));
    let absent = DiskState::Absent;
    replace_file(&folder, &deep, b"deep one", T1, absent, OldFile::Trash).unwrap();
    assert_eq!(fs::read(verbatim(&root, &deep)).unwrap(), b"deep one");

    let report = scan_full(&folder);
    let before = expected(&report, &deep);
    let outcome = replace_file(&folder, &deep, b"deep two!", T2, before, OldFile::Trash).unwrap();
    assert_eq!(fs::read(verbatim(&root, &deep)).unwrap(), b"deep two!");
    let before = expected(&scan_full(&folder), &deep);
    folder.trash(&trash_plan(&deep, before)).unwrap();
    folder.restore(&outcome.trashed.unwrap()).unwrap();
    assert_eq!(fs::read(verbatim(&root, &deep)).unwrap(), b"deep one");
}

/// Steps work on a read-only file, and the attribute stays on the user's file: when its time is
/// set, when it is moved aside, and when it comes back.
#[test]
fn read_only_files_stay_read_only() {
    let root = local_root();
    write_local(root.path(), "manual.pdf", b"first edition", T1);
    let file = root.path().join("manual.pdf");
    let read_only = |file: &Path| fs::metadata(file).unwrap().permissions().readonly();
    let mut permissions = fs::metadata(&file).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&file, permissions).unwrap();
    let folder = open_local(LocalFs::new(), root.path());

    let dated = folder.set_metadata(&MetadataPlan {
        path: path("manual.pdf"),
        expected: expected(&scan_full(&folder), "manual.pdf"),
        mtime_ns: T2,
        exec: false,
    });
    if let Err(error) = dated {
        skip(&format!("no time can be set on a read-only file: {error}"));
    } else {
        assert_eq!(mtime_of(&file), T2);
    }
    assert!(read_only(&file));

    let before = expected(&scan_full(&folder), "manual.pdf");
    let outcome = replace_file(
        &folder,
        "manual.pdf",
        b"second edition",
        T3,
        before,
        OldFile::Trash,
    )
    .unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"second edition");
    fs::remove_file(&file).unwrap();
    folder.restore(&outcome.trashed.unwrap()).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"first edition");
    assert!(read_only(&file));

    // Purging removes the old version although it is read-only.
    let before = expected(&scan_full(&folder), "manual.pdf");
    folder.trash(&trash_plan("manual.pdf", before)).unwrap();
    let purged = folder.purge_trash(now_s() + 31 * DAY_S, 30).unwrap();
    assert_eq!((purged.purged, purged.failed.len()), (1, 0), "{purged:?}");
}

#[test]
fn a_name_that_is_not_utf16_is_reported() {
    let root = local_root();
    write_local(root.path(), "fine.txt", b"fine", T1);
    let name = OsString::from_wide(&[0x61, 0xD800, 0x62]);
    if let Err(error) = fs::write(root.path().join(&name), b"lone surrogate") {
        return skip(&format!("the filesystem refuses the name: {error}"));
    }
    let folder = open_local(LocalFs::new(), root.path());
    let report = scan_full(&folder);
    assert!(found(&report, "fine.txt").is_some());
    let names: Vec<_> = report
        .invalid
        .iter()
        .map(|name| name.disk_name.as_slice())
        .collect();
    assert_eq!(names, [b"a\xED\xA0\x80b"], "{report:?}");
    assert!(root.path().join(&name).exists());
}

const KILL_ROOT: &str = "SYNCROH_KILL_TEST_ROOT";

fn version(n: u32) -> Vec<u8> {
    format!("version {n:08} {}", "x".repeat(20_000)).into_bytes()
}

fn version_of(bytes: &[u8]) -> u32 {
    let text = std::str::from_utf8(bytes).unwrap();
    let n = text["version ".len()..][..8].parse().unwrap();
    assert_eq!(bytes, version(n), "a torn file");
    n
}

/// Replaces one file with the next version again and again, until the parent test kills it.
fn replace_until_killed(root: &Path) -> ! {
    let folder = open_local(LocalFs::new(), root);
    let mut n = version_of(&fs::read(root.join("data.bin")).unwrap());
    loop {
        let before = expected(&scan_full(&folder), "data.bin");
        replace_file(
            &folder,
            "data.bin",
            &version(n + 1),
            T1 + i64::from(n) * SECOND,
            before,
            OldFile::Trash,
        )
        .unwrap();
        n += 1;
        println!("replaced");
    }
}

/// Between its two renames a replace has the old file in the trash and nothing at the path. A
/// process killed there, or anywhere else, leaves the newest version whole in one of the two.
#[test]
fn a_replace_killed_midway_loses_nothing() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    if let Some(root) = std::env::var_os(KILL_ROOT) {
        replace_until_killed(Path::new(&root));
    }
    let root = local_root();
    write_local(root.path(), "data.bin", &version(0), T1);
    let file = root.path().join("data.bin");
    let mut newest = 0;
    let mut recovered = 0;
    for round in 0..12u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_replace_killed_midway_loses_nothing"])
            .arg("--nocapture")
            .env(KILL_ROOT, root.path())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert!(lines.any(|line| line.unwrap().ends_with("replaced")));
        std::thread::sleep(Duration::from_millis(round * 37 % 200));
        child.kill().unwrap();
        child.wait().unwrap();

        let folder = open_local(LocalFs::new(), root.path());
        let trash = folder.list_trash().unwrap();
        let in_trash = |n: u32| {
            trash
                .iter()
                .find(|entry| entry.content == Some(hash(&version(n))))
        };
        if !file.exists() {
            recovered += 1;
            let last = trash.last().expect("the old file is in the trash");
            folder.restore(&last.id).unwrap();
        }
        let now = version_of(&fs::read(&file).unwrap());
        assert!(now > newest, "round {round}: {now} after {newest}");
        for old in newest..now {
            assert!(in_trash(old).is_some(), "round {round}: lost {old}");
        }
        newest = now;
    }
    eprintln!("the path was empty after {recovered} of 12 kills");
}

/// The same, stopped exactly between the renames.
#[test]
fn an_old_file_left_in_the_trash_can_be_restored() {
    let root = local_root();
    write_local(root.path(), "a.txt", b"old text", T1);
    open_local(LocalFs::new(), root.path());
    let entry = root.path().join(".syncroh/trash/100-1-1-1");
    fs::create_dir(&entry).unwrap();
    let hex: String = hash(b"old text")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let meta = format!(
        "syncroh-trash 1\npath=a.txt\ntrashed_at_s=100\nreason=replaced\nkind=file\nsize=8\n\
         mtime_ns={T1}\ncontent={hex}\nstate=pending\nstaged_ino=1\n"
    );
    fs::write(entry.join("meta"), meta).unwrap();
    fs::rename(root.path().join("a.txt"), entry.join("data")).unwrap();

    let folder = open_local(LocalFs::new(), root.path());
    let entries = folder.list_trash().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].content, Some(hash(b"old text")));
    assert_eq!(folder.restore(&entries[0].id).unwrap(), path("a.txt"));
    let file = root.path().join("a.txt");
    assert_eq!(fs::read(&file).unwrap(), b"old text");
    assert_eq!(mtime_of(&file), T1);
}
