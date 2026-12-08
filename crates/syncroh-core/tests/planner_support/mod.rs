// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures shared by the planner test binaries; each binary uses only some of them.

#![allow(dead_code, unused_imports)]

pub use std::collections::{BTreeMap, BTreeSet};
pub use std::sync::Arc;
pub use std::time::Duration;

pub use syncroh_core::conflict::DEFAULT_MTIME_TOLERANCE_NS;
pub use syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
pub use syncroh_core::guard::{DeleteSource, GATHER_QUIET, GuardSettings};
pub use syncroh_core::index::{DeviceShort, FileRecord, Kind, SignedBatch, VersionVector};
pub use syncroh_core::paths::{InvalidReason, NfcPath, Target};
pub use syncroh_core::planner::{
    AuthorProgress, BatchRequest, Command, DiskState, Event, IgnoreMatcher, OldFile, PauseReason,
    Planner, PlannerConfig, PlannerState, RejectReason, ScanResult, ScanScope, ScannedFile,
    StatusEvent,
};
pub use syncroh_core::spec::{EffectiveDevice, EffectiveFolder, EffectiveSpec, PolicyFile};

pub const FOLDER: &str = "photos";
pub const T0: u64 = 1_800_000_000;
pub const SECOND: i64 = 1_000_000_000;

#[path = "../common/mod.rs"]
mod common;
pub mod compact;
pub use common::key;

pub fn at(seconds: u64) -> Duration {
    Duration::from_secs(T0 + seconds)
}

pub fn path(text: &str) -> NfcPath {
    NfcPath::parse(text).unwrap()
}

pub fn hash(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// `local`, `peer` and `desk` share `photos`, `nas` holds it receive-only, `tv` is enrolled
/// without it.
pub struct World {
    pub root: Fingerprint,
    pub local: Arc<SigningKey>,
    pub peer: SigningKey,
    pub nas: SigningKey,
    pub tv: SigningKey,
    pub stranger: SigningKey,
    pub desk: SigningKey,
}

impl World {
    pub fn new() -> World {
        World {
            root: key(1, "root").public().fingerprint(),
            local: Arc::new(key(2, "device")),
            peer: key(3, "device"),
            nas: key(4, "device"),
            tv: key(5, "device"),
            stranger: key(6, "device"),
            desk: key(7, "device"),
        }
    }

    pub fn spec(&self, policies: Vec<PolicyFile>) -> EffectiveSpec {
        let fp = |key: &SigningKey| key.public().fingerprint();
        let device = |name: &str| EffectiveDevice {
            name: name.to_owned(),
            endpoint_id: [0; 32],
            groups: BTreeSet::new(),
        };
        let devices = BTreeMap::from([
            (fp(&self.local), device("local")),
            (fp(&self.peer), device("peer")),
            (fp(&self.nas), device("nas")),
            (fp(&self.tv), device("tv")),
            (fp(&self.desk), device("desk")),
        ]);
        let folder = EffectiveFolder {
            members: BTreeSet::from([
                fp(&self.local),
                fp(&self.peer),
                fp(&self.nas),
                fp(&self.desk),
            ]),
            receive_only: BTreeSet::from([fp(&self.nas)]),
            send_only: BTreeSet::new(),
        };
        EffectiveSpec {
            devices,
            admins: BTreeSet::new(),
            folders: BTreeMap::from([(FOLDER.to_owned(), folder)]),
            approvals: 1,
            policy_sets: vec![policies],
            absence_limit_days: syncroh_core::spec::DEFAULT_ABSENCE_LIMIT_DAYS,
        }
    }

    pub fn config(&self) -> PlannerConfig {
        PlannerConfig {
            folder: FOLDER.to_owned(),
            cluster_id: self.root,
            epoch: 1,
            target: Target::default(),
            guard: GuardSettings::default(),
            mtime_tolerance_ns: DEFAULT_MTIME_TOLERANCE_NS,
            is_ignored: IgnoreMatcher::none(),
            compact_min_records: syncroh_core::planner::COMPACT_MIN_RECORDS,
        }
    }

    /// A planner on this world's spec, signing as `key`.
    pub fn build(&self, config: PlannerConfig, key: Arc<SigningKey>) -> Planner {
        Planner::new(config, key, &self.spec(Vec::new()))
    }

    pub fn planner_with(&self, guard: GuardSettings, policies: Vec<PolicyFile>) -> Planner {
        let config = PlannerConfig {
            guard,
            ..self.config()
        };
        Planner::new(config, self.local.clone(), &self.spec(policies))
    }

    pub fn planner(&self) -> Planner {
        self.planner_with(GuardSettings::default(), Vec::new())
    }
}

pub fn file(name: &str, content: u8, mtime_s: i64) -> ScannedFile {
    ScannedFile {
        path: path(name),
        disk_name: None,
        kind: Kind::File,
        size: 10,
        mtime_ns: mtime_s * SECOND,
        exec: false,
        symlink_target: None,
        content: Some(hash(content)),
    }
}

pub fn full_scan(files: Vec<ScannedFile>) -> Event {
    Event::Scanned(scan_result(ScanScope::Full, files))
}

/// A scan of `scope` that found `files`, saw everything, and ran with no step in flight.
pub fn scan_result(scope: ScanScope, files: Vec<ScannedFile>) -> ScanResult {
    ScanResult {
        scope,
        found: files,
        unknown: Vec::new(),
        started: None,
    }
}

/// A record authored by `author`, live with `content` or a tombstone when `None`.
pub fn record(author: &SigningKey, name: &str, content: Option<u8>, mtime_s: i64) -> FileRecord {
    let device = DeviceShort::of(&author.public().fingerprint());
    let mut version = VersionVector::new();
    version.bump(device, T0).unwrap();
    FileRecord {
        path: path(name),
        kind: Kind::File,
        deleted: content.is_none(),
        size: if content.is_some() { 10 } else { 0 },
        mtime_ns: mtime_s * SECOND,
        exec: false,
        symlink_target: None,
        content: content.map(hash),
        content_version: version.clone(),
        mode_version: version.clone(),
        version,
        modified_by: device,
        sequence: 0,
    }
}

pub fn batch(
    world: &World,
    author: &SigningKey,
    first_seq: u64,
    records: Vec<FileRecord>,
) -> Event {
    batch_in(world, author, 7, first_seq, records)
}

pub fn batch_in(
    world: &World,
    author: &SigningKey,
    epoch: u64,
    first_seq: u64,
    records: Vec<FileRecord>,
) -> Event {
    let records = records
        .into_iter()
        .zip(first_seq..)
        .map(|(record, sequence)| FileRecord { sequence, ..record })
        .collect();
    let signed = SignedBatch::sign(
        author,
        &world.root,
        FOLDER.to_owned(),
        epoch,
        first_seq,
        records,
    )
    .unwrap();
    Event::RemoteBatch(signed)
}

/// Handles `event`, then [`Event::Tick`] once the delete guard's quiet period has passed, so
/// the local deletes the event found are judged (M3 decision 22); the commands of both.
pub fn handle_and_judge(planner: &mut Planner, now: Duration, event: Event) -> Vec<Command> {
    let mut commands = planner.handle(now, event);
    commands.extend(planner.handle(now + GATHER_QUIET, Event::Tick));
    commands
}

pub fn sent_paths(commands: &[Command]) -> Vec<(String, bool)> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::SendBatch(batch) => Some(batch),
            _ => None,
        })
        .flat_map(|batch| &batch.records)
        .map(|record| (record.path.to_string(), record.deleted))
        .collect()
}

pub fn fetched(commands: &[Command]) -> Vec<(String, [u8; 32])> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::RequestBlocks(request) => Some((request.path.to_string(), request.content)),
            _ => None,
        })
        .collect()
}

pub fn touches_disk(command: &Command) -> bool {
    matches!(
        command,
        Command::RequestBlocks(_)
            | Command::Replace(_)
            | Command::MoveToTrash(_)
            | Command::SetMetadata(_)
    )
}

pub fn scan_of(paths: &[&str], files: Vec<ScannedFile>) -> Event {
    Event::Scanned(scan_result(
        ScanScope::Paths(paths.iter().map(|name| path(name)).collect()),
        files,
    ))
}

pub fn dir(name: &str, mtime_s: i64) -> ScannedFile {
    ScannedFile {
        kind: Kind::Dir,
        size: 0,
        content: None,
        ..file(name, 0, mtime_s)
    }
}

/// `record` changed by `author` after `base`: the author's counter bumped at `T0 + seconds`.
pub fn edit(
    author: &SigningKey,
    base: &FileRecord,
    content: Option<u8>,
    mtime_s: i64,
    seconds: u64,
) -> FileRecord {
    let device = DeviceShort::of(&author.public().fingerprint());
    let mut version = base.version.clone();
    version.bump(device, T0 + seconds).unwrap();
    FileRecord {
        deleted: content.is_none(),
        size: if content.is_some() { 10 } else { 0 },
        mtime_ns: mtime_s * SECOND,
        content: content.map(hash),
        content_version: version.clone(),
        mode_version: base.mode_version.clone(),
        version,
        modified_by: device,
        ..base.clone()
    }
}

pub fn dir_record(author: &SigningKey, name: &str, mtime_s: i64) -> FileRecord {
    FileRecord {
        kind: Kind::Dir,
        size: 0,
        content: None,
        ..record(author, name, Some(0), mtime_s)
    }
}

pub fn replaces(commands: &[Command]) -> Vec<&syncroh_core::planner::ReplacePlan> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::Replace(plan) => Some(plan),
            _ => None,
        })
        .collect()
}

pub fn trashed(commands: &[Command]) -> Vec<String> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::MoveToTrash(plan) => Some(plan.path.to_string()),
            _ => None,
        })
        .collect()
}

pub fn reports(commands: &[Command]) -> Vec<&StatusEvent> {
    commands
        .iter()
        .filter_map(|command| match command {
            Command::Report(event) => Some(event),
            _ => None,
        })
        .collect()
}

pub fn file_state(content: u8, mtime_s: i64) -> DiskState {
    DiskState::File {
        content: Some(hash(content)),
        size: 10,
        mtime_ns: mtime_s * SECOND,
        exec: false,
    }
}
