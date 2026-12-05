// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The sans-IO planner for one folder: events in, commands out. It reads no clock, disk or
//! network; the caller passes the time and executes the commands.
//!
//! Disk steps run one at a time per path. While a step is in flight, later remote records for
//! that path wait and are merged after [`Event::Applied`], against the record the step
//! committed. The index changes only when a step completes, so for a present path it describes
//! the disk; the only other beliefs about the disk are this device's refused changes (`unsent`)
//! and deletes the guard holds. After [`Event::ApplyFailed`] the path is rescanned: if the disk
//! changed, the scan records the local change and the waiting records merge against it, so a
//! concurrent edit becomes a conflict (decision 36); if not, the path is reported and parked
//! until a new event for it.

mod apply;
mod local;
mod receive;
mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::{Fingerprint, SigningKey};
use crate::guard::{DeleteGuard, GuardSettings};
use crate::ignore::reevaluate;
use crate::index::{FileRecord, IndexEntry, LocalState};
use crate::paths::{NfcPath, Target};
use crate::policy::{Action, Authorizer, Decision, PolicyError, Principal, Resource};
use crate::spec::EffectiveSpec;
use apply::{Failed, Held, Op, Step};
pub use types::*;

/// How far past the current Unix time a version counter may be. Counters are
/// max(counter + 1, unix time) (decision 30), so an honest device runs ahead only by its number
/// of changes; a counter beyond this would let a peer push others towards overflow.
pub const COUNTER_AHEAD_LIMIT_SECS: u64 = 1 << 32;

pub struct PlannerConfig {
    pub folder: String,
    pub cluster_root: Fingerprint,
    /// The local index database's epoch (decision 30); [`Planner::restore`] takes the saved one.
    pub epoch: u64,
    pub target: Target,
    pub guard: GuardSettings,
    pub mtime_tolerance_ns: i64,
    pub is_ignored: IgnoreMatcher,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No full scan yet: records for paths not on disk are stored without touching it, records
    /// for present paths wait, and the first full scan merges them with the disk (decision 43,
    /// and decision 62 after a reset).
    AwaitingScan {
        resync: bool,
    },
    /// After an index reset, until [`Event::PullDone`]; scans are dropped.
    Pulling,
    Running,
    Stopped,
}

/// One planner per folder. The device key is shared with the node through an `Arc`, since
/// `SigningKey` cannot be cloned and a borrowed key would tie the planner's lifetime to it.
pub struct Planner {
    config: PlannerConfig,
    key: Arc<SigningKey>,
    me: Fingerprint,
    authorizer: Option<Authorizer>,
    devices: BTreeSet<Fingerprint>,
    phase: Phase,
    index: BTreeMap<NfcPath, IndexEntry>,
    /// This device's changes the policy refused: what is on disk instead of the index record.
    unsent: BTreeMap<NfcPath, FileRecord>,
    next_seq: u64,
    progress: BTreeMap<Fingerprint, AuthorProgress>,
    guard: DeleteGuard,
    held: BTreeMap<NfcPath, Held>,
    ops: BTreeMap<NfcPath, Op>,
    /// Remote records waiting for the step in flight at their path.
    waiting: BTreeMap<NfcPath, Vec<FileRecord>>,
    /// Steps that would remove a directory that still has live entries below it.
    blocked: BTreeMap<NfcPath, Step>,
    failed: BTreeMap<NfcPath, Failed>,
}

impl Planner {
    /// A planner for a folder with an empty index, waiting for its first full scan.
    pub fn new(
        config: PlannerConfig,
        key: Arc<SigningKey>,
        spec: &EffectiveSpec,
    ) -> Result<Planner, PolicyError> {
        let authorizer = Authorizer::new(spec)?;
        let me = key.public().fingerprint();
        Ok(Planner {
            guard: DeleteGuard::new(config.guard),
            config,
            key,
            me,
            authorizer: Some(authorizer),
            devices: spec.devices.keys().copied().collect(),
            phase: Phase::AwaitingScan { resync: false },
            index: BTreeMap::new(),
            unsent: BTreeMap::new(),
            next_seq: 1,
            progress: BTreeMap::new(),
            held: BTreeMap::new(),
            ops: BTreeMap::new(),
            waiting: BTreeMap::new(),
            blocked: BTreeMap::new(),
            failed: BTreeMap::new(),
        })
    }

    /// Rebuilds a planner from saved state. Nothing touches the disk until the returned
    /// commands are answered: a full rescan, or the rest of an interrupted pull.
    pub fn restore(
        mut config: PlannerConfig,
        key: Arc<SigningKey>,
        spec: &EffectiveSpec,
        state: PlannerState,
    ) -> Result<(Planner, Vec<Command>), PolicyError> {
        config.epoch = state.epoch;
        let mut planner = Planner::new(config, key, spec)?;
        planner.next_seq = state.next_seq;
        planner.progress = state
            .progress
            .into_iter()
            .map(|author| (author.author, author.progress))
            .collect();
        for entry in state.entries {
            planner.index.insert(entry.record.path.clone(), entry);
        }
        for record in state.unsent {
            planner.unsent.insert(record.path.clone(), record);
        }
        for record in state.pending {
            planner
                .waiting
                .entry(record.path.clone())
                .or_default()
                .push(record);
        }
        let commands = if state.resyncing {
            planner.phase = Phase::Pulling;
            vec![Command::RequestBatches(planner.batch_request())]
        } else {
            vec![Command::Rescan(ScanScope::Full)]
        };
        Ok((planner, commands))
    }

    pub fn state(&self) -> PlannerState {
        let pending = self
            .waiting
            .values()
            .flatten()
            .chain(self.failed.values().flat_map(|failed| &failed.records))
            .chain(self.ops.values().filter_map(|op| op.source.as_ref()))
            .chain(self.blocked.values().map(|step| &step.source))
            .chain(self.held.values().filter_map(|held| match held {
                Held::Remote(step) => Some(&step.source),
                Held::LocalDelete => None,
            }))
            .cloned()
            .collect();
        PlannerState {
            epoch: self.config.epoch,
            next_seq: self.next_seq,
            progress: self
                .progress
                .iter()
                .map(|(&author, &progress)| AuthorState { author, progress })
                .collect(),
            entries: self.index.values().cloned().collect(),
            unsent: self.unsent.values().cloned().collect(),
            pending,
            resyncing: matches!(
                self.phase,
                Phase::Pulling | Phase::AwaitingScan { resync: true }
            ),
        }
    }

    pub fn handle(&mut self, now: Duration, event: Event) -> Vec<Command> {
        let mut out = Vec::new();
        if self.phase == Phase::Stopped {
            return out;
        }
        match event {
            Event::MarkerMissing => {
                self.phase = Phase::Stopped;
                out.push(Command::PauseFolder(PauseReason::MarkerMissing));
            }
            Event::SpecChanged(spec) => self.set_spec(&spec, &mut out),
            Event::IgnoreChanged(matcher) => self.ignore_changed(matcher, &mut out),
            Event::Scanned(scan) => self.on_scan(now, scan, &mut out),
            Event::RemoteBatch(batch) => self.on_batch(now, batch, &mut out),
            Event::BlocksReady { content } => self.on_blocks_ready(content, &mut out),
            Event::Applied { path } => self.on_applied(&path),
            Event::ApplyFailed { path } => self.on_apply_failed(path, &mut out),
            Event::GuardConfirmed => self.on_guard_confirmed(now, &mut out),
            Event::IndexReset { epoch } => self.reset(epoch, &mut out),
            Event::PullDone => {
                if self.phase == Phase::Pulling {
                    self.phase = Phase::AwaitingScan { resync: true };
                    out.push(Command::Rescan(ScanScope::Full));
                }
            }
        }
        if self.phase == Phase::Running {
            self.retry_waiting(now, &mut out);
        }
        out
    }

    /// What this device holds, to ask peers for the rest when a connection opens.
    pub fn batch_request(&self) -> BatchRequest {
        BatchRequest {
            folder: self.config.folder.clone(),
            seen: self.progress.clone(),
        }
    }

    pub fn entry(&self, path: &NfcPath) -> Option<&IndexEntry> {
        self.index.get(path)
    }

    fn set_spec(&mut self, spec: &EffectiveSpec, out: &mut Vec<Command>) {
        self.devices = spec.devices.keys().copied().collect();
        self.authorizer = match Authorizer::new(spec) {
            Ok(authorizer) => Some(authorizer),
            Err(error) => {
                out.push(Command::Report(StatusEvent::PolicyUnavailable {
                    message: error.to_string(),
                }));
                None
            }
        };
    }

    /// A newly ignored path keeps its record; an un-ignored one is rescanned, so a missing file
    /// is pulled (after the name check) and never deleted (decision 52).
    fn ignore_changed(&mut self, matcher: IgnoreMatcher, out: &mut Vec<Command>) {
        let mut unignored = Vec::new();
        for (path, entry) in &mut self.index {
            let state = reevaluate(path, entry.local, |path| matcher.matches(path));
            if state == LocalState::NeedsScan && entry.local != LocalState::NeedsScan {
                unignored.push(path.clone());
            }
            entry.local = state;
        }
        self.config.is_ignored = matcher;
        if self.phase == Phase::Running && !unignored.is_empty() {
            out.push(Command::Rescan(ScanScope::Paths(unignored)));
        }
    }

    fn reset(&mut self, epoch: u64, out: &mut Vec<Command>) {
        self.config.epoch = epoch;
        self.index.clear();
        self.unsent.clear();
        self.next_seq = 1;
        self.progress.clear();
        self.guard = DeleteGuard::new(self.config.guard);
        self.held.clear();
        self.ops.clear();
        self.waiting.clear();
        self.blocked.clear();
        self.failed.clear();
        self.phase = Phase::Pulling;
        out.push(Command::RequestBatches(self.batch_request()));
    }

    fn allowed(&self, author: &Fingerprint, path: &NfcPath, deleted: bool) -> bool {
        let action = if deleted {
            Action::Delete
        } else {
            Action::Write
        };
        let resource = Resource::Path {
            folder: self.config.folder.clone(),
            path: path.as_str().to_owned(),
        };
        self.authorizer.as_ref().is_some_and(|authorizer| {
            authorizer.check(&Principal(*author), action, &resource) == Decision::Allow
        })
    }

    fn store(&mut self, record: FileRecord, local: LocalState, disk_name: Option<Vec<u8>>) {
        let path = record.path.clone();
        self.index.insert(
            path,
            IndexEntry {
                record,
                local,
                disk_name,
            },
        );
    }

    /// Stores a record that now describes the disk.
    fn commit(&mut self, entry: IndexEntry) {
        self.unsent.remove(&entry.record.path);
        self.index.insert(entry.record.path.clone(), entry);
    }

    /// The live version believed to be on disk: a refused local change, else the index
    /// record of a present path. A delete the guard holds is already gone from disk.
    fn on_disk_record(&self, path: &NfcPath) -> Option<&FileRecord> {
        if matches!(self.held.get(path), Some(Held::LocalDelete)) {
            return None;
        }
        let record = match self.unsent.get(path) {
            Some(unsent) => unsent,
            None => {
                let entry = self.index.get(path)?;
                if entry.local != LocalState::Present {
                    return None;
                }
                &entry.record
            }
        };
        (!record.deleted).then_some(record)
    }

    fn disk_state(&self, path: &NfcPath) -> DiskState {
        self.on_disk_record(path)
            .map_or(DiskState::Absent, DiskState::of_record)
    }

    fn on_disk(&self, path: &NfcPath) -> bool {
        self.on_disk_record(path).is_some()
    }

    fn live_files(&self) -> u64 {
        let live = self.index.keys().filter(|path| self.on_disk(path)).count();
        u64::try_from(live).unwrap_or(u64::MAX)
    }

    fn mtime_differs(&self, a: i64, b: i64) -> bool {
        a.abs_diff(b) > self.config.mtime_tolerance_ns.unsigned_abs()
    }
}
