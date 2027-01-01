// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The sans-IO planner for one folder: events in, commands out. It reads no clock, disk or
//! network; the caller passes the time and executes the commands.
//!
//! Disk steps run one at a time per path, and never below a path whose step is in flight.
//! While a step is in flight, later remote records for that path wait and are merged after
//! [`Event::Applied`], against the record the step committed. A step still only fetching its
//! content has not touched the disk, so a newer record or a scan that finds the user changed
//! the path drops it instead ([`Command::CancelFetch`]). The index changes only when a
//! step completes, so for a present path it describes the disk; the only other beliefs about
//! the disk are this device's refused changes (`unsent`), deletes the guard holds or gathers,
//! and the directories that hold present entries. After [`Event::ApplyFailed`] the path is
//! rescanned: if the disk changed, the scan records the local change and the waiting records
//! merge against it, so a concurrent edit becomes a conflict (decision 36); if not, the path
//! is reported and parked, and retried on the next full scan, when a step above or below it
//! completes, or when a new record for it arrives.
//!
//! A device that merges concurrent records with different payloads publishes the result as its
//! own signed record (decision 64), with the merged version plus its own bump, so every device
//! ends on that record whatever order the inputs arrived in. Records with the same payload, as
//! two resolutions of one conflict are, merge without a further resolution.

mod admit;
mod apply;
mod committed;
mod compact;
mod copies;
mod delete_guard;
mod fetch;
mod history;
mod limits;
mod local;
mod names;
mod publish;
mod receive;
mod retry;
mod scan_window;
mod send_only;
mod state;
mod tree;
mod types;
mod unmerged;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::{Fingerprint, SigningKey};
use crate::guard::{DeleteGuard, DeleteSource, GuardSettings};
use crate::ignore::reevaluate;
use crate::index::{BaseInfo, DeviceShort, FileRecord, IndexEntry, LocalState, VersionVector};
use crate::paths::{InvalidReason, NfcPath, Target};
use crate::policy::{Action, Authorizer, Decision, Principal, Resource};
use crate::spec::EffectiveSpec;
use apply::{Failed, Held, Op, Step};
pub use compact::COMPACT_MIN_RECORDS;
use copies::CopyWait;
pub use types::*;

/// How far past the current Unix time a version counter may be. Counters are
/// max(counter + 1, unix time) (decision 30), so an honest device runs ahead only by its number
/// of changes; a counter beyond this would let a peer push others towards overflow.
pub const COUNTER_AHEAD_LIMIT_SECS: u64 = 1 << 32;

pub struct PlannerConfig {
    pub folder: String,
    /// What batches are signed and checked for: the genesis root fingerprint.
    pub cluster_id: Fingerprint,
    /// The epoch this device signs in: the local index database's (decision 30), raised by
    /// each compaction (M2 decision 2); [`Planner::restore`] takes the saved one.
    pub epoch: u64,
    pub target: Target,
    pub guard: GuardSettings,
    pub mtime_tolerance_ns: i64,
    pub is_ignored: IgnoreMatcher,
    /// How many of its records in its current epoch must be superseded before this device
    /// compacts it; [`COMPACT_MIN_RECORDS`] outside tests.
    pub compact_min_records: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No full scan yet: records for paths not on disk are stored without touching it, records
    /// for present paths wait, and the first full scan merges them with the disk (decision 43,
    /// and decision 62 after a reset).
    AwaitingScan {
        resync: bool,
    },
    /// After an index reset, until a pull that some peer answered; scans are dropped.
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
    /// Per author, the next sequence expected in each of its epochs.
    progress: BTreeMap<Fingerprint, BTreeMap<u64, u64>>,
    guard: DeleteGuard,
    held: BTreeMap<NfcPath, Held>,
    ops: BTreeMap<NfcPath, Op>,
    /// Remote records waiting for the step in flight at their path.
    waiting: BTreeMap<NfcPath, Vec<FileRecord>>,
    /// Conflicting records held unmerged at paths this device does not hold yet; see
    /// [`unmerged`].
    unmerged: BTreeMap<NfcPath, Vec<FileRecord>>,
    /// Steps that wait for the tree around them: a step in flight above them, or a directory
    /// that still has live entries below it.
    blocked: BTreeMap<NfcPath, Step>,
    failed: BTreeMap<NfcPath, Failed>,
    /// A name on disk may have gone, so names skipped for it may fit now; see [`names`].
    names_freed: bool,
    /// Paths reported as stuck, so a retry that fails again is not reported twice.
    stuck: BTreeSet<NfcPath>,
    /// Paths the first scan after an index reset could not hash; each keeps the resync rules
    /// (decision 62) until a scan hashes it.
    resync_paths: BTreeSet<NfcPath>,
    /// The records seen per path while resyncing, so a local copy of a version a user later
    /// replaced goes to trash instead of becoming a conflict copy (decision 62).
    known_records: BTreeMap<NfcPath, Vec<FileRecord>>,
    /// Merged records committed during the current event, published as resolutions before
    /// waiting records merge and when the event's work is done.
    resolutions: Vec<IndexEntry>,
    /// Conflict copies of remote losers not here yet, by copy path; see [`CopyWait`].
    copy_waits: BTreeMap<NfcPath, CopyWait>,
    /// The last [`ISSUED_LIMIT`] records this device signed in the current epoch, by
    /// sequence, to tell its own batches from a clone's.
    issued: BTreeMap<u64, FileRecord>,
    /// The folder's members, from the spec.
    members: BTreeSet<Fingerprint>,
    /// Digests of the last records received per author and epoch, to notice two devices
    /// signing different records under one identity.
    received: BTreeMap<(Fingerprint, u64), BTreeMap<u64, [u8; 48]>>,
    /// Authors two devices sign as; their batches are refused until the spec changes.
    cloned_authors: BTreeSet<Fingerprint>,
    /// Another device signs as this one; the folder stays stopped, across restarts too.
    cloned_identity: bool,
    /// Pulls that some peer answered, counted to let tree conflicts wait for one.
    pulls_completed: u64,
    /// Paths a scan found below a step in flight, rescanned once nothing above them is busy.
    deferred_scans: BTreeSet<NfcPath>,
    scan_window: scan_window::ScanWindow,
    /// Paths with a tree conflict, and `pulls_completed` when it was first seen.
    tree_conflicts: BTreeMap<NfcPath, u64>,
    /// Batches refused because their author could not write a path, in arrival order.
    refused: Vec<RefusedBatch>,
    /// Per author and epoch, the sequence a gap last asked peers for. A gap at the same place
    /// does not ask again: peers that refused a batch never stored it, so their answers can
    /// hold the same gap, and asking on every answer would never stop.
    gap_requests: BTreeMap<(Fingerprint, u64), u64>,
    /// Reports from building the planner, returned by the next [`Planner::handle`].
    queued_reports: Vec<Command>,
    /// The spec makes this device send-only for the folder (M2 decision 19).
    send_only: bool,
    /// On a send-only device, incoming records not applied and not merged into the index,
    /// newest per path; see [`send_only`].
    out_of_sync: BTreeMap<NfcPath, Vec<FileRecord>>,
    /// [`Event::Override`] arrived before the first full scan.
    override_requested: bool,
    /// Per author and epoch, received sequences not yet committed to the index: the path
    /// of a merged record, or `None` from a batch not merged; see [`committed`].
    uncommitted: BTreeMap<(Fingerprint, u64), BTreeMap<u64, Option<NfcPath>>>,
    /// The newest base per author, this device's own included; see [`compact`].
    bases: BTreeMap<Fingerprint, BaseInfo>,
    /// Per path, the epoch and record this device last signed there; see [`history`].
    own_records: BTreeMap<NfcPath, (u64, FileRecord)>,
    /// Per path, the unreplaced author epochs that delivered records there, with the version
    /// of the first; see [`history`].
    sources: BTreeMap<NfcPath, BTreeMap<(Fingerprint, u64), VersionVector>>,
    /// The other members' acknowledgements, from the last [`Event::Acks`].
    member_acks: Option<Vec<MemberAck>>,
}

/// How many of its own signed records a planner keeps to recognise a clone.
pub const ISSUED_LIMIT: usize = 4096;

impl Planner {
    /// A planner for a folder with an empty index, waiting for its first full scan. A spec
    /// whose policy does not load leaves the planner denying everything, as
    /// [`Event::SpecChanged`] does; the first [`Planner::handle`] reports it.
    pub fn new(config: PlannerConfig, key: Arc<SigningKey>, spec: &EffectiveSpec) -> Planner {
        let me = key.public().fingerprint();
        let members = folder_members(spec, &config.folder);
        let mut planner = Planner {
            guard: DeleteGuard::new(config.guard),
            config,
            key,
            me,
            authorizer: None,
            devices: BTreeSet::new(),
            phase: Phase::AwaitingScan { resync: false },
            index: BTreeMap::new(),
            unsent: BTreeMap::new(),
            next_seq: 1,
            progress: BTreeMap::new(),
            held: BTreeMap::new(),
            ops: BTreeMap::new(),
            waiting: BTreeMap::new(),
            unmerged: BTreeMap::new(),
            blocked: BTreeMap::new(),
            failed: BTreeMap::new(),
            names_freed: false,
            stuck: BTreeSet::new(),
            resync_paths: BTreeSet::new(),
            known_records: BTreeMap::new(),
            resolutions: Vec::new(),
            copy_waits: BTreeMap::new(),
            issued: BTreeMap::new(),
            members,
            received: BTreeMap::new(),
            cloned_authors: BTreeSet::new(),
            cloned_identity: false,
            pulls_completed: 0,
            deferred_scans: BTreeSet::new(),
            scan_window: Default::default(),
            tree_conflicts: BTreeMap::new(),
            refused: Vec::new(),
            gap_requests: BTreeMap::new(),
            queued_reports: Vec::new(),
            send_only: false,
            out_of_sync: BTreeMap::new(),
            override_requested: false,
            uncommitted: BTreeMap::new(),
            bases: BTreeMap::new(),
            own_records: BTreeMap::new(),
            sources: BTreeMap::new(),
            member_acks: None,
        };
        let mut reports = Vec::new();
        planner.load_spec(spec, &mut reports);
        planner.queued_reports = reports;
        planner
    }

    /// An index reset is still pulling the cluster's index or waiting for the full scan after
    /// it. Only then may a batch of this device's own from a newer epoch be its own from
    /// before the reset (decision 30), and only this survives a restart as `resyncing`.
    fn pulling_after_reset(&self) -> bool {
        matches!(
            self.phase,
            Phase::Pulling | Phase::AwaitingScan { resync: true }
        )
    }

    /// The resync rules (decision 62) apply at `path`: during the pull phase everywhere, and
    /// later at a path no scan has hashed or seen since the reset.
    fn resync_rules_apply_at(&self, path: &NfcPath) -> bool {
        self.pulling_after_reset() || self.resync_paths.contains(path)
    }

    /// Handles one event and returns the commands to execute. Before executing a
    /// [`Command::SendBatch`] the driver must durably store [`Planner::state`], taken after
    /// this call; see there.
    pub fn handle(&mut self, now: Duration, event: Event) -> Vec<Command> {
        let mut out = std::mem::take(&mut self.queued_reports);
        if self.phase == Phase::Stopped {
            return out;
        }
        let scan_with_holds = matches!(event, Event::Scanned(_)) && !self.held.is_empty();
        match event {
            Event::MarkerMissing => self.stop(PauseReason::MarkerMissing, &mut out),
            Event::SpecChanged(spec) => self.set_spec(now, &spec, &mut out),
            Event::IgnoreChanged(matcher) => self.ignore_changed(now, matcher, &mut out),
            Event::Scanned(scan) => {
                self.names_freed = true;
                self.on_scan(now, scan, &mut out);
            }
            Event::RemoteBatch(batch) => self.on_batch(now, batch, &mut out),
            Event::BlocksReady { content } => self.on_blocks_ready(content, &mut out),
            Event::Applied { path } => self.on_applied(&path),
            Event::ApplyFailed { path } => self.on_apply_failed(path, &mut out),
            Event::GuardConfirmed => self.on_guard_confirmed(now, &mut out),
            Event::GuardRejected => self.on_guard_rejected(now, &mut out),
            Event::IndexReset { epoch } => self.reset(epoch, &mut out),
            Event::PullDone { answered } => self.pull_done(answered, &mut out),
            Event::Override => self.override_requested = true,
            Event::Acks(acks) => self.on_acks(now, acks, &mut out),
            // Gathered deletes due now are judged below, as after every event.
            Event::Tick => {}
        }
        if self.override_requested && self.phase == Phase::Running {
            self.override_requested = false;
            self.override_out_of_sync(now, &mut out);
        }
        self.judge_gathered_deletes(now, &mut out);
        self.lift_guard_if_released(scan_with_holds);
        // Resolutions are published before waiting records merge, so those merge against the
        // published record rather than the unsigned one it replaces.
        self.publish_resolutions(now, &mut out);
        if self.phase == Phase::Running {
            self.take_freed_names(now, &mut out);
            self.retry_waiting(now, &mut out);
            self.publish_resolutions(now, &mut out);
        }
        self.prune_committed();
        out
    }

    fn stop(&mut self, reason: PauseReason, out: &mut Vec<Command>) {
        self.phase = Phase::Stopped;
        self.cloned_identity |= reason == PauseReason::ClonedIdentity;
        out.push(Command::PauseFolder(reason));
    }

    /// Leaves the pull once a peer answered, or at once for the folder's only member.
    fn pull_done(&mut self, answered: usize, out: &mut Vec<Command>) {
        if answered > 0 {
            self.pulls_completed += 1;
        }
        let alone = self.members.iter().all(|member| *member == self.me);
        if self.phase == Phase::Pulling && (answered > 0 || alone) {
            self.phase = Phase::AwaitingScan { resync: true };
            out.push(Command::Rescan(ScanScope::Full));
        }
    }

    /// What this device holds, to ask peers for the rest when a connection opens.
    /// It lists this device's own current epoch too, so peers do not send its batches back.
    pub fn batch_request(&self) -> BatchRequest {
        let mut progress = self.progress.clone();
        progress
            .entry(self.me)
            .or_default()
            .insert(self.config.epoch, self.next_seq);
        let seen = progress
            .into_iter()
            .map(|(author, epochs)| {
                let epochs = epochs
                    .into_iter()
                    .map(|(epoch, next_seq)| AuthorProgress { epoch, next_seq })
                    .collect();
                (author, epochs)
            })
            .collect();
        BatchRequest {
            folder: self.config.folder.clone(),
            seen,
        }
    }

    pub fn entry(&self, path: &NfcPath) -> Option<&IndexEntry> {
        self.index.get(path)
    }

    /// Paths whose delete, local or incoming, the delete guard holds until confirmed.
    pub fn held_deletes(&self) -> impl Iterator<Item = &NfcPath> {
        self.held.keys()
    }

    /// Paths of this device's changes the policy refused, which stay local (decision 47).
    pub fn unsent(&self) -> impl Iterator<Item = &NfcPath> {
        self.unsent.keys()
    }

    /// The direction of the deletes that paused the folder, while the delete guard holds them.
    pub fn delete_guard_paused(&self) -> Option<DeleteSource> {
        self.guard.paused_by()
    }

    /// Paths where incoming conflicting records wait until this device scans the file or can
    /// create its name (decision 68).
    pub fn waiting_scan(&self) -> impl Iterator<Item = &NfcPath> {
        self.unmerged.keys()
    }

    /// What the cluster holds and this device cannot store, and why (decision 18).
    pub fn not_stored(&self) -> impl Iterator<Item = (&NfcPath, InvalidReason)> {
        self.index
            .iter()
            .filter_map(|(path, entry)| match entry.local {
                LocalState::Invalid(reason) if !entry.record.deleted => Some((path, reason)),
                _ => None,
            })
    }

    /// Paths whose step failed with the disk unchanged, until a retry works or the path changes.
    pub fn stuck(&self) -> impl Iterator<Item = &NfcPath> {
        self.stuck
            .iter()
            .filter(|path| self.failed.contains_key(path) || self.ops.contains_key(path))
    }

    /// The content hash and path of every file the index holds as present on this device,
    /// without copying the index, for serving block requests.
    pub fn content_paths(&self) -> impl Iterator<Item = ([u8; 32], &NfcPath)> {
        self.index.values().filter_map(|entry| {
            let record = &entry.record;
            let present = !record.deleted
                && record.kind == crate::index::Kind::File
                && entry.local == LocalState::Present;
            Some((record.content.filter(|_| present)?, &record.path))
        })
    }

    /// Takes the spec's devices, members and policy. A policy that does not load leaves no
    /// authorizer, so everything is denied, and is reported.
    fn load_spec(&mut self, spec: &EffectiveSpec, out: &mut Vec<Command>) {
        self.devices = spec.devices.keys().copied().collect();
        self.members = folder_members(spec, &self.config.folder);
        self.send_only = spec
            .folders
            .get(&self.config.folder)
            .is_some_and(|folder| folder.send_only.contains(&self.me));
        self.cloned_authors.clear();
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

    /// Refused changes the new policy allows are dropped from `unsent` and rescanned, so the
    /// scan compares the disk with the index again and sends them; refused batches it allows
    /// are fetched again.
    fn set_spec(&mut self, now: Duration, spec: &EffectiveSpec, out: &mut Vec<Command>) {
        let was_send_only = self.send_only;
        self.load_spec(spec, out);
        self.send_only_changed(was_send_only, out);
        let granted: Vec<NfcPath> = self
            .unsent
            .iter()
            .filter(|(path, record)| self.allowed(&self.me, path, record.deleted))
            .map(|(path, _)| path.clone())
            .collect();
        for path in &granted {
            self.unsent.remove(path);
        }
        if self.phase == Phase::Running && !granted.is_empty() {
            out.push(Command::Rescan(ScanScope::Paths(granted)));
        }
        self.refetch_refused(out);
        self.prune_history(now, out);
    }

    /// A newly ignored path keeps its record; an un-ignored one is rescanned, so a missing file
    /// is pulled (after the name check) and never deleted (decision 52).
    fn ignore_changed(&mut self, now: Duration, matcher: IgnoreMatcher, out: &mut Vec<Command>) {
        let mut unignored = Vec::new();
        for (path, entry) in &mut self.index {
            let kind = entry.record.kind;
            let state = reevaluate(path, entry.local, |path| matcher.matches(path, kind));
            if state == LocalState::NeedsScan && entry.local != LocalState::NeedsScan {
                unignored.push(path.clone());
            }
            entry.local = state;
        }
        self.config.is_ignored = matcher;
        if self.phase == Phase::Running && !unignored.is_empty() {
            out.push(Command::Rescan(ScanScope::Paths(unignored)));
        }
        self.prune_history(now, out);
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
        self.stuck.clear();
        self.resync_paths.clear();
        self.known_records.clear();
        self.resolutions.clear();
        self.copy_waits.clear();
        self.issued.clear();
        self.received.clear();
        self.tree_conflicts.clear();
        self.deferred_scans.clear();
        self.refused.clear();
        self.gap_requests.clear();
        self.out_of_sync.clear();
        self.uncommitted.clear();
        self.bases.clear();
        self.own_records.clear();
        self.sources.clear();
        self.phase = Phase::Pulling;
        out.push(Command::RequestBatches(self.batch_request()));
    }

    /// Whether the device that wrote `record`'s content may still write (or, for a tombstone,
    /// delete) its path. A device no longer in the spec may not (decision 50).
    fn content_author_allowed(&self, record: &FileRecord) -> bool {
        self.devices
            .iter()
            .find(|device| DeviceShort::of(device) == record.modified_by)
            .is_some_and(|author| self.allowed(author, &record.path, record.deleted))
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
        let path = entry.record.path.clone();
        self.unsent.remove(&path);
        self.index.insert(path.clone(), entry);
        self.prune_out_of_sync(&path);
    }

    /// The record the index holds for `path`, whatever its local state.
    fn synced_record(&self, path: &NfcPath) -> Option<&FileRecord> {
        self.index.get(path).map(|entry| &entry.record)
    }

    /// The live version believed to be on disk: a refused local change, else the index
    /// record of a present path. A delete the guard holds or gathers is already gone from disk.
    fn on_disk_record(&self, path: &NfcPath) -> Option<&FileRecord> {
        if self.local_delete_pending(path) {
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

    /// The believed disk state; a path with no live record but present entries below it is a
    /// directory, whatever its own record says.
    fn disk_state(&self, path: &NfcPath) -> DiskState {
        match self.on_disk_record(path) {
            Some(record) => DiskState::of_record(record),
            None if self.has_present_children(path) => DiskState::Dir,
            None => DiskState::Absent,
        }
    }

    /// Whether anything is on disk below `path`, synced or refused: the planner's belief about
    /// the disk. [`Planner::below`] splits the same entries into synced and refused, because a
    /// step treats them differently, and the tree-conflict check asks instead what the
    /// records want below a path, including records that could not land yet.
    fn has_present_children(&self, path: &NfcPath) -> bool {
        apply::children(&self.index, path).any(|child| self.on_disk(child))
            || apply::children(&self.unsent, path).any(|child| !self.unsent[child].deleted)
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

fn folder_members(spec: &EffectiveSpec, folder: &str) -> BTreeSet<Fingerprint> {
    spec.folders
        .get(folder)
        .map(|folder| folder.members.clone())
        .unwrap_or_default()
}
