// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders on filesystems that cannot store everything that syncs: exec bits, symlinks, names. Two
//! planners exchange their batches and run their steps on in-memory folders, as nodes do.

mod storage_support;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use storage_support::*;
use syncroh_node::syncroh_core::crypto::{Seed, SigningKey};
use syncroh_node::syncroh_core::guard::GuardSettings;
use syncroh_node::syncroh_core::index::LocalState;
use syncroh_node::syncroh_core::paths::{InvalidReason, Target};
use syncroh_node::syncroh_core::planner::{
    COMPACT_MIN_RECORDS, Command, Event, IgnoreMatcher, Planner, PlannerConfig, StatusEvent,
};
use syncroh_node::syncroh_core::spec::{EffectiveDevice, EffectiveFolder, EffectiveSpec};

const PHOTOS: &str = "photos";

/// One device: a planner whose steps run on its folder.
struct Device {
    fs: MemFs,
    root: PathBuf,
    folder: FolderHandle,
    planner: Planner,
    reports: Vec<StatusEvent>,
    metadata_steps: usize,
}

/// Two devices sharing `photos`; `limited` is on the filesystem under test.
struct Pair {
    capable: Device,
    limited: Device,
    /// Seconds since the start; every event takes one.
    clock: u64,
}

fn device_key(seed: u8) -> Arc<SigningKey> {
    Arc::new(SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), "device").unwrap())
}

impl Device {
    fn new(fs: MemFs, key: Arc<SigningKey>, spec: &EffectiveSpec) -> Device {
        let root = PathBuf::from("/folder");
        fs.user_create_dir(&root, ".syncroh").unwrap();
        let folder = fs.open_folder(&root, FolderSettings::default()).unwrap();
        Device::with_folder(fs, root, folder, key, spec)
    }

    fn with_folder(
        fs: MemFs,
        root: PathBuf,
        folder: FolderHandle,
        key: Arc<SigningKey>,
        spec: &EffectiveSpec,
    ) -> Device {
        let config = PlannerConfig {
            folder: PHOTOS.to_owned(),
            cluster_id: device_key(1).public().fingerprint(),
            epoch: 1,
            target: folder.target(),
            guard: GuardSettings::default(),
            mtime_tolerance_ns: folder.settings().mtime_tolerance_ns,
            is_ignored: IgnoreMatcher::none(),
            compact_min_records: COMPACT_MIN_RECORDS,
        };
        Device {
            fs,
            root,
            folder,
            planner: Planner::new(config, key, spec),
            reports: Vec::new(),
            metadata_steps: 0,
        }
    }

    fn write(&self, name: &str, bytes: &[u8], mtime_ns: i64) {
        self.fs
            .user_write(&self.root, name, bytes, mtime_ns)
            .unwrap();
    }

    fn set_exec(&self, name: &str, exec: bool) {
        self.fs.user_set_exec(&self.root, name, exec).unwrap();
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.fs.user_read(&self.root, name)
    }

    fn record(&self, name: &str) -> FileRecord {
        self.planner.entry(&path(name)).unwrap().record.clone()
    }

    fn scan(&self, scope: &ScanScope) -> Event {
        let rules = IgnoreRules::new(&[]).unwrap();
        Event::Scanned(
            scan(&self.folder, scope, &ScanOptions::new(&rules))
                .unwrap()
                .result,
        )
    }

    /// Runs a command that only concerns this device, and returns the event that answers it.
    fn run(&mut self, command: Command) -> Option<Event> {
        let answer = |path: &NfcPath, failed: Option<StorageError>| match failed {
            None => Event::Applied { path: path.clone() },
            Some(_) => Event::ApplyFailed { path: path.clone() },
        };
        match command {
            Command::Replace(plan) => {
                Some(answer(&plan.record.path, self.folder.replace(&plan).err()))
            }
            Command::MoveToTrash(plan) => Some(answer(&plan.path, self.folder.trash(&plan).err())),
            Command::SetMetadata(plan) => {
                self.metadata_steps += 1;
                Some(answer(&plan.path, self.folder.set_metadata(&plan).err()))
            }
            Command::Rescan(scope) => Some(self.scan(&scope)),
            Command::Report(event) => {
                self.reports.push(event);
                None
            }
            Command::CancelFetch { .. } | Command::RequestBatches(_) => None,
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Whether the file on disk has its exec bit, as a scan sees it.
    fn exec_on_disk(&self, name: &str) -> bool {
        found(&scan_full(&self.folder), name).unwrap().exec
    }
}

impl Pair {
    fn new(limited: MemFs) -> Pair {
        Pair::with_limited(|key, spec| Device::new(limited, key, spec))
    }

    /// `limited` is the folder at `root` on this computer's disk; a test reads and changes its
    /// files there.
    fn on_disk(root: &Path) -> Pair {
        Pair::with_limited(|key, spec| {
            let folder = open_local(LocalFs::new(), root);
            Device::with_folder(MemFs::new(), root.to_owned(), folder, key, spec)
        })
    }

    fn with_limited(limited: impl FnOnce(Arc<SigningKey>, &EffectiveSpec) -> Device) -> Pair {
        let keys = [device_key(2), device_key(3)];
        let members: BTreeSet<_> = keys.iter().map(|key| key.public().fingerprint()).collect();
        let device = |name: &str| EffectiveDevice {
            name: name.to_owned(),
            endpoint_id: [0; 32],
            groups: BTreeSet::new(),
        };
        let spec = EffectiveSpec {
            devices: members.iter().map(|id| (*id, device("device"))).collect(),
            admins: BTreeSet::new(),
            folders: BTreeMap::from([(
                PHOTOS.to_owned(),
                EffectiveFolder {
                    members,
                    receive_only: BTreeSet::new(),
                    send_only: BTreeSet::new(),
                },
            )]),
            approvals: 1,
            policy_sets: vec![Vec::new()],
            absence_limit_days: 90,
        };
        let [first, second] = keys;
        Pair {
            capable: Device::new(MemFs::new(), first, &spec),
            limited: limited(second, &spec),
            clock: 0,
        }
    }

    /// Scans both folders and exchanges batches until neither device has anything to do.
    /// Returns the records each device published, the capable one's first.
    fn sync(&mut self) -> [Vec<FileRecord>; 2] {
        let mut published = [Vec::new(), Vec::new()];
        let mut events: VecDeque<(usize, Event)> = VecDeque::new();
        for index in 0..2 {
            let scanned = self.device(index).scan(&ScanScope::Full);
            events.push_back((index, scanned));
        }
        let mut quiet_ticks = 0;
        for _ in 0..200 {
            let Some((index, event)) = events.pop_front() else {
                // Local deletes wait for the delete guard's quiet period.
                if quiet_ticks == 2 {
                    return published;
                }
                quiet_ticks += 1;
                self.clock += 60;
                events.extend([(0, Event::Tick), (1, Event::Tick)]);
                continue;
            };
            self.clock += 1;
            let now = Duration::from_secs(1_800_000_000 + self.clock);
            let commands = self.device(index).planner.handle(now, event);
            for command in commands {
                match command {
                    Command::SendBatch(batch) => {
                        published[index].extend(batch.records.iter().cloned());
                        events.push_back((1 - index, Event::RemoteBatch(batch)));
                    }
                    Command::RequestBlocks(request) => {
                        let name = request.path.as_str();
                        let bytes = self.device(1 - index).read(name).unwrap();
                        prepare(&self.device(index).folder, &bytes);
                        let content = request.content;
                        events.push_back((index, Event::BlocksReady { content }));
                    }
                    other => events.extend(self.device(index).run(other).map(|e| (index, e))),
                }
            }
        }
        panic!("the devices never settled");
    }

    fn device(&mut self, index: usize) -> &mut Device {
        match index {
            0 => &mut self.capable,
            _ => &mut self.limited,
        }
    }
}

#[test]
fn folders_report_what_their_filesystem_cannot_store() {
    let target = |fs: MemFs| {
        let root = Path::new("/folder");
        fs.user_create_dir(root, ".syncroh").unwrap();
        fs.open_folder(root, FolderSettings::default())
            .unwrap()
            .target()
    };
    let all = Target {
        windows_names: cfg!(windows),
        ..Target::default()
    };
    assert_eq!(target(MemFs::new()), all);
    assert_eq!(
        target(MemFs::new().without_exec_bit()),
        Target {
            no_exec_bit: true,
            ..all
        }
    );
    assert_eq!(
        target(MemFs::new().without_symlinks()),
        Target {
            no_symlinks: true,
            ..all
        }
    );
    assert_eq!(
        target(MemFs::new().without_special_chars()),
        Target {
            no_special_chars: !cfg!(windows),
            ..all
        }
    );

    let root = local_root();
    let local = open_local(LocalFs::new(), root.path()).target();
    assert_eq!(local.no_exec_bit, cfg!(windows), "{local:?}");
    assert_eq!(local.no_symlinks, cfg!(windows), "{local:?}");
    assert!(!local.no_special_chars, "{local:?}");
    let left: Vec<_> = fs::read_dir(root.path().join(".syncroh/tmp"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["case-probe"], "probes are removed");
}

/// A disk mounted read-only shows every file as executable where it has no exec bits. Taking it
/// for one that has them would make them executable on every device.
#[cfg(unix)]
#[test]
fn a_disk_that_cannot_be_probed_keeps_its_last_answer() {
    let root = local_root();
    let no_exec_bit = open_local(LocalFs::new(), root.path()).target().no_exec_bit;
    let limits = root.path().join(".syncroh/limits");
    let kept = fs::read_to_string(&limits).unwrap();
    assert_eq!(kept.starts_with("exec=no\n"), no_exec_bit, "{kept}");

    let tmp = root.path().join(".syncroh/tmp");
    let probed = |writable: bool| {
        let mode = if writable { 0o700 } else { 0o500 };
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).unwrap();
        open_local(LocalFs::new(), root.path()).target().no_exec_bit
    };
    assert_eq!(probed(false), no_exec_bit);
    if fs::File::create(tmp.join("root-writes-anywhere")).is_ok() {
        return;
    }
    fs::write(&limits, "exec=no\nlink=yes\n").unwrap();
    assert!(probed(false));
    assert!(!probed(true));
    assert!(fs::read_to_string(&limits).unwrap().starts_with("exec=yes"));
}

/// A device whose filesystem has no exec bits holds the file, records the bit other devices
/// set, and publishes it unchanged with its own edits; only a device that has the bit changes
/// it.
#[test]
fn a_device_without_exec_bits_keeps_them_for_others() {
    let mut pair = Pair::new(MemFs::new().without_exec_bit());
    pair.capable.write("tool.sh", b"echo one", T1);
    pair.capable.set_exec("tool.sh", true);
    let [_, by_limited] = pair.sync();
    assert_eq!(
        pair.limited.read("tool.sh").as_deref(),
        Some(&b"echo one"[..])
    );
    assert!(pair.limited.record("tool.sh").exec);
    assert_eq!(by_limited, [], "a scan published what it cannot store");

    // A change of the bit alone is recorded without a step on disk.
    for exec in [false, true] {
        pair.capable.set_exec("tool.sh", exec);
        let [_, by_limited] = pair.sync();
        assert_eq!(pair.limited.record("tool.sh").exec, exec);
        assert_eq!(by_limited, []);
        assert_eq!(pair.limited.metadata_steps, 0);
    }

    // Edits go both ways and keep the bit.
    pair.limited.write("tool.sh", b"echo two!", T2);
    pair.sync();
    assert_eq!(
        pair.capable.read("tool.sh").as_deref(),
        Some(&b"echo two!"[..])
    );
    assert!(pair.capable.exec_on_disk("tool.sh"));
    pair.capable.write("tool.sh", b"echo three", T3);
    let [_, by_limited] = pair.sync();
    assert_eq!(
        pair.limited.read("tool.sh").as_deref(),
        Some(&b"echo three"[..])
    );
    assert_eq!(by_limited, []);

    // A FAT mount can show every file as executable; a new file is not.
    pair.limited.write("photo.jpg", b"pixels", T1);
    pair.limited.set_exec("photo.jpg", true);
    pair.sync();
    assert!(!pair.capable.exec_on_disk("photo.jpg"));
}

/// Where symlinks cannot be created an incoming one is listed, never written, and never
/// published as deleted, whatever it replaces and whatever replaces it.
#[test]
fn an_incoming_symlink_is_listed_where_links_cannot_exist() {
    let mut pair = Pair::new(MemFs::new().without_symlinks());
    let listed = |pair: &Pair| {
        let entry = pair.limited.planner.entry(&path("latest")).unwrap();
        let skipped = StatusEvent::NameSkipped {
            path: path("latest"),
            reason: InvalidReason::NoSymlinks,
        };
        assert_eq!(entry.record.kind, Kind::Symlink);
        assert_eq!(
            entry.local,
            LocalState::Invalid(InvalidReason::NoSymlinks),
            "{:?}",
            pair.limited.reports
        );
        pair.limited
            .reports
            .iter()
            .filter(|report| **report == skipped)
            .count()
    };
    let link = |pair: &Pair| {
        let capable = &pair.capable;
        capable
            .fs
            .user_symlink(&capable.root, "latest", "a.txt")
            .unwrap();
    };
    let unlink = |pair: &Pair| {
        let capable = &pair.capable;
        capable.fs.user_remove(&capable.root, "latest").unwrap();
    };
    let on_disk = |device: &Device| found(&scan_full(&device.folder), "latest").cloned();

    link(&pair);
    for _ in 0..2 {
        let [_, by_limited] = pair.sync();
        assert_eq!(listed(&pair), 1);
        assert_eq!(on_disk(&pair.limited), None);
        assert_eq!(by_limited, []);
    }

    // A file in its place exists on both; a symlink in the file's place sends it to the trash.
    unlink(&pair);
    pair.capable.write("latest", b"a file now", T1);
    pair.sync();
    assert_eq!(
        pair.limited.read("latest").as_deref(),
        Some(&b"a file now"[..])
    );
    unlink(&pair);
    link(&pair);
    let [_, by_limited] = pair.sync();
    assert_eq!(listed(&pair), 2);
    assert_eq!(on_disk(&pair.limited), None);
    assert_eq!(by_limited, []);
    let trash = pair.limited.folder.list_trash().unwrap();
    assert_eq!(
        trash.last().unwrap().content,
        Some(hash(b"a file now")),
        "{trash:?}"
    );

    assert!(on_disk(&pair.capable).is_some());
    unlink(&pair);
    pair.sync();
    assert!(pair.limited.record("latest").deleted);
}

/// A name the filesystem refuses is listed without fetching its content, and the file arrives once
/// it is renamed.
#[cfg(unix)]
#[test]
fn a_name_with_a_refused_character_is_listed_until_it_is_renamed() {
    let mut pair = Pair::new(MemFs::new().without_special_chars());
    pair.capable.write("at 10:30?.txt", b"notes", T1);
    pair.capable.write("plain.txt", b"plain", T1);
    for _ in 0..2 {
        let [_, by_limited] = pair.sync();
        assert_eq!(by_limited, []);
        let not_stored: Vec<_> = pair.limited.planner.not_stored().collect();
        let name = path("at 10:30?.txt");
        assert_eq!(not_stored, [(&name, InvalidReason::WindowsName)]);
    }
    assert!(pair.limited.read("plain.txt").is_some());
    let capable = &pair.capable;
    capable
        .fs
        .user_remove(&capable.root, "at 10:30?.txt")
        .unwrap();
    pair.capable.write("at 10.30.txt", b"notes", T1);
    pair.sync();
    assert_eq!(pair.limited.planner.not_stored().count(), 0);
    assert_eq!(
        pair.limited.read("at 10.30.txt").as_deref(),
        Some(&b"notes"[..])
    );
}

/// On the disk of this computer, which ignores case on macOS and Windows. The other device is in
/// memory, where both names can exist.
#[test]
fn names_that_differ_only_in_case_on_a_real_disk() {
    let root = local_root();
    let mut pair = Pair::on_disk(root.path());
    let ignores_case = pair.limited.folder.target().case_insensitive;
    // A Mac can have a disk that does not; GitHub's has none.
    if cfg!(windows) || (cfg!(target_os = "macos") && std::env::var_os("GITHUB_ACTIONS").is_some())
    {
        assert!(ignores_case, "this run tests nothing");
    }
    let on_disk = || -> Vec<(String, String)> {
        let mut files: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name() != ".syncroh")
            .map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                (name, fs::read_to_string(entry.path()).unwrap())
            })
            .collect();
        files.sort();
        files
    };
    let files = |expected: &[(&str, &str)]| -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect()
    };
    let skipped = |pair: &Pair| -> Vec<String> {
        let not_stored = pair.limited.planner.not_stored();
        not_stored
            .map(|(path, reason)| {
                assert_eq!(reason, InvalidReason::CaseClash);
                path.to_string()
            })
            .collect()
    };
    let remove = |pair: &Pair, name: &str| {
        let capable = &pair.capable;
        capable.fs.user_remove(&capable.root, name).unwrap();
    };

    pair.capable.write("Same.txt", b"upper", T1);
    pair.capable.write("same.txt", b"lower", T1);
    let [_, by_limited] = pair.sync();
    assert_eq!(by_limited, []);
    if !ignores_case {
        assert_eq!(
            on_disk(),
            files(&[("Same.txt", "upper"), ("same.txt", "lower")])
        );
        return;
    }
    assert_eq!(on_disk(), []);
    assert_eq!(skipped(&pair), ["Same.txt", "same.txt"]);

    // The other one arrives once one is gone, and follows a rename that changes only the case.
    remove(&pair, "same.txt");
    let [_, by_limited] = pair.sync();
    assert_eq!(by_limited, []);
    assert_eq!(on_disk(), files(&[("Same.txt", "upper")]));
    remove(&pair, "Same.txt");
    pair.capable.write("SAME.txt", b"upper", T2);
    let [_, by_limited] = pair.sync();
    assert_eq!(by_limited, []);
    assert_eq!(on_disk(), files(&[("SAME.txt", "upper")]));

    // A file that is here already stays untouched until its user deletes it.
    pair.capable.write("same.txt", b"lower", T3);
    pair.sync();
    assert_eq!(on_disk(), files(&[("SAME.txt", "upper")]));
    assert_eq!(skipped(&pair), ["same.txt"]);
    fs::remove_file(root.path().join("SAME.txt")).unwrap();
    pair.sync();
    assert_eq!(on_disk(), files(&[("same.txt", "lower")]));
    assert_eq!(skipped(&pair), [""; 0]);
    assert_eq!(pair.capable.read("SAME.txt"), None);
    assert_eq!(
        pair.capable.read("same.txt").as_deref(),
        Some(&b"lower"[..])
    );
}
