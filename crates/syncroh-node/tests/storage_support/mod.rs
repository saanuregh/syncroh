// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers shared by the storage test binaries.

#![allow(dead_code, unused_imports)]

pub use std::fs;
#[cfg(unix)]
pub use std::os::unix::fs::{PermissionsExt, symlink};
pub use std::path::{Path, PathBuf};
pub use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use syncroh_node::scan::{IgnoreRules, ScanOptions, ScanReport, SkipReason, scan};
pub use syncroh_node::storage::{
    FolderHandle, FolderSettings, LocalFs, MemFs, Refusal, StepOutcome, Storage, StorageError,
    TrashId, TrashReason,
};
pub use syncroh_node::syncroh_core::index::{DeviceShort, FileRecord, Kind, VersionVector};
pub use syncroh_node::syncroh_core::paths::NfcPath;
pub use syncroh_node::syncroh_core::planner::{
    DiskState, MetadataPlan, OldFile, ReplacePlan, ScanScope, ScannedFile, TrashPlan,
};
pub use tempfile::TempDir;

pub const SECOND: i64 = 1_000_000_000;
pub const T1: i64 = 1_700_000_000 * SECOND;
pub const T2: i64 = T1 + 60 * SECOND;
pub const T3: i64 = T1 + 120 * SECOND;
pub const DAY_S: u64 = 86_400;

pub fn path(text: &str) -> NfcPath {
    NfcPath::parse(text).unwrap()
}

pub fn hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn system_time(ns: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(ns as u64)
}

/// A temp folder with its `.syncroh` marker.
pub fn local_root() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::create_dir(dir.path().join(".syncroh")).unwrap();
    dir
}

pub fn open_local(storage: LocalFs, root: &Path) -> FolderHandle {
    storage
        .open_folder(root, FolderSettings::default())
        .unwrap()
}

pub fn write_local(root: &Path, rel: &str, bytes: &[u8], mtime_ns: i64) {
    let file_path = root.join(rel);
    fs::create_dir_all(file_path.parent().unwrap()).unwrap();
    fs::write(&file_path, bytes).unwrap();
    fs::File::options()
        .write(true)
        .open(&file_path)
        .unwrap()
        .set_modified(system_time(mtime_ns))
        .unwrap();
}

pub fn scan_full(folder: &FolderHandle) -> ScanReport {
    let rules = IgnoreRules::new(&[]).unwrap();
    scan(folder, &ScanScope::Full, &ScanOptions::new(&rules)).unwrap()
}

pub fn found<'a>(report: &'a ScanReport, text: &str) -> Option<&'a ScannedFile> {
    report
        .result
        .found
        .iter()
        .find(|file| file.path.as_str() == text)
}

pub fn expected(report: &ScanReport, text: &str) -> DiskState {
    let file = found(report, text).unwrap_or_else(|| panic!("{text} not scanned"));
    match file.kind {
        Kind::File => DiskState::File {
            content: file.content,
            size: file.size,
            mtime_ns: file.mtime_ns,
            exec: file.exec,
        },
        Kind::Dir => DiskState::Dir,
        Kind::Symlink => DiskState::Symlink {
            target: file.symlink_target.clone().unwrap(),
        },
    }
}

pub fn file_record(text: &str, bytes: &[u8], mtime_ns: i64, exec: bool) -> FileRecord {
    FileRecord {
        path: path(text),
        kind: Kind::File,
        deleted: false,
        size: bytes.len() as u64,
        mtime_ns,
        exec,
        symlink_target: None,
        content: Some(hash(bytes)),
        version: VersionVector::new(),
        content_version: VersionVector::new(),
        mode_version: VersionVector::new(),
        modified_by: DeviceShort(1),
        sequence: 1,
    }
}

/// Puts `bytes` in `.syncroh/tmp` as verified content, as a finished transfer does.
pub fn prepare(folder: &FolderHandle, bytes: &[u8]) {
    let mut temp = folder.create_temp().unwrap();
    temp.write_at(0, bytes).unwrap();
    folder.finish_temp(temp, &hash(bytes)).unwrap();
}

pub fn replace_file(
    folder: &FolderHandle,
    text: &str,
    bytes: &[u8],
    mtime_ns: i64,
    expected: DiskState,
    old: OldFile,
) -> Result<StepOutcome, StorageError> {
    prepare(folder, bytes);
    folder.replace(&ReplacePlan {
        record: file_record(text, bytes, mtime_ns, false),
        expected,
        old,
    })
}

pub fn mtime_of(file: &Path) -> i64 {
    let modified = fs::metadata(file).unwrap().modified().unwrap();
    modified.duration_since(UNIX_EPOCH).unwrap().as_nanos() as i64
}

pub fn is_concurrent(result: &Result<impl std::fmt::Debug, StorageError>) -> bool {
    matches!(result, Err(StorageError::ConcurrentChange { .. }))
}

/// A folder the same script runs against, through storage and as a user.
pub enum Fixture {
    Local(TempDir),
    Memory(MemFs, PathBuf),
}

impl Fixture {
    fn write(&self, rel: &str, bytes: &[u8], mtime_ns: i64) {
        match self {
            Fixture::Local(root) => write_local(root.path(), rel, bytes, mtime_ns),
            Fixture::Memory(fs, root) => fs.user_write(root, rel, bytes, mtime_ns).unwrap(),
        }
    }

    fn mkdir(&self, rel: &str) {
        match self {
            Fixture::Local(root) => fs::create_dir(root.path().join(rel)).unwrap(),
            Fixture::Memory(fs, root) => fs.user_create_dir(root, rel).unwrap(),
        }
    }

    #[cfg(unix)]
    fn symlink(&self, rel: &str, target: &str) {
        match self {
            Fixture::Local(root) => symlink(target, root.path().join(rel)).unwrap(),
            Fixture::Memory(fs, root) => fs.user_symlink(root, rel, target).unwrap(),
        }
    }

    #[cfg(unix)]
    fn set_exec(&self, rel: &str) {
        match self {
            Fixture::Local(root) => {
                let file = root.path().join(rel);
                fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
            }
            Fixture::Memory(fs, root) => fs.user_set_exec(root, rel, true).unwrap(),
        }
    }

    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        match self {
            Fixture::Local(root) => fs::read(root.path().join(rel)).ok(),
            Fixture::Memory(fs, root) => fs.user_read(root, rel),
        }
    }

    fn open(&self) -> FolderHandle {
        match self {
            Fixture::Local(root) => open_local(LocalFs::new(), root.path()),
            Fixture::Memory(fs, root) => fs.open_folder(root, FolderSettings::default()).unwrap(),
        }
    }
}

/// What a scan shows, without directory mtimes, which differ between filesystems.
pub fn summary(report: &ScanReport) -> Vec<String> {
    report
        .result
        .found
        .iter()
        .map(|file| {
            let mtime = if file.kind == Kind::Dir {
                0
            } else {
                file.mtime_ns
            };
            format!(
                "{} {:?} size={} mtime={} exec={} target={:?} content={:?}",
                file.path,
                file.kind,
                file.size,
                mtime,
                file.exec,
                file.symlink_target,
                file.content.map(|c| c[0])
            )
        })
        .collect()
}

pub fn outcome(result: Result<StepOutcome, StorageError>) -> String {
    match result {
        Ok(outcome) => format!("ok trashed={}", outcome.trashed.is_some()),
        Err(StorageError::ConcurrentChange { path }) => format!("concurrent {path}"),
        Err(StorageError::Refused { path, reason }) => format!("refused {path} {reason:?}"),
        Err(other) => format!("error {other}"),
    }
}

pub fn run_script(fixture: &Fixture) -> Vec<String> {
    fixture.mkdir(".syncroh");
    fixture.write("a.txt", b"alpha", T1);
    fixture.mkdir("dir");
    fixture.write("dir/b.sh", b"#!/bin/sh", T2);
    #[cfg(unix)]
    fixture.set_exec("dir/b.sh");
    fixture.mkdir("empty");
    #[cfg(unix)]
    fixture.symlink("ln", "a.txt");
    // Windows has no exec bits, and links only with a privilege.
    #[cfg(windows)]
    fixture.write("ln", b"no link", T1);
    let folder = fixture.open();
    let mut log = Vec::new();

    let first = scan_full(&folder);
    assert_eq!(
        found(&first, "a.txt").unwrap().content,
        Some(hash(b"alpha"))
    );
    log.extend(summary(&first));

    log.push(outcome(replace_file(
        &folder,
        "a.txt",
        b"charlie",
        T3,
        expected(&first, "a.txt"),
        OldFile::Trash,
    )));
    log.push(outcome(folder.trash(&TrashPlan {
        path: path("dir/b.sh"),
        expected: expected(&first, "dir/b.sh"),
        old: OldFile::Trash,
    })));
    log.push(outcome(replace_file(
        &folder,
        "new/deep/c.txt",
        b"delta",
        T1,
        DiskState::Absent,
        OldFile::Trash,
    )));
    log.push(outcome(replace_file(
        &folder,
        "empty",
        b"echo",
        T2,
        DiskState::Dir,
        OldFile::Trash,
    )));
    log.push(outcome(replace_file(
        &folder,
        "a.txt",
        b"foxtrot",
        T2,
        expected(&first, "a.txt"),
        OldFile::Trash,
    )));
    log.push(outcome(replace_file(
        &folder,
        "ln",
        b"golf",
        T2,
        expected(&first, "ln"),
        OldFile::ConflictCopy(path("a.txt")),
    )));
    log.push(outcome(replace_file(
        &folder,
        "ln",
        b"hotel",
        T2,
        expected(&first, "ln"),
        OldFile::ConflictCopy(path("ln (conflict)")),
    )));

    let mut trash = folder.list_trash().unwrap();
    trash.sort_by(|a, b| a.path.cmp(&b.path));
    for entry in &trash {
        log.push(format!(
            "trash {} {:?} {:?} size={} content={:?}",
            entry.path,
            entry.reason,
            entry.kind,
            entry.size,
            entry.content.map(|c| c[0])
        ));
    }
    let script = trash.iter().find(|entry| entry.path.as_str() == "dir/b.sh");
    log.push(format!(
        "restored {}",
        folder.restore(&script.unwrap().id).unwrap()
    ));
    log.push(format!("a.txt holds {:?}", fixture.read("a.txt")));
    log.extend(summary(&scan_full(&folder)));
    let purged = folder.purge_trash(now_s() + 31 * DAY_S, 30).unwrap().purged;
    log.push(format!("purged {purged}"));
    log
}
