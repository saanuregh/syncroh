// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What `Node::status` reports.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use iroh::EndpointId;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::LogHash;
use syncroh_core::paths::{InvalidReason, NfcPath};
use syncroh_core::planner::{PauseReason, StatusEvent};

use super::folder::FolderRuntime;
use crate::keys::KeyBackend;

/// What [`Node::status`] reports.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub device: Fingerprint,
    /// False while the device waits for a member to bring it the membership log (headless
    /// enrollment); no folder runs until then.
    pub enrolled: bool,
    /// The user paused syncing on this device ([`super::Node::set_paused`]).
    pub paused: bool,
    pub endpoint_id: EndpointId,
    pub key_backend: KeyBackend,
    pub peers: Vec<PeerStatus>,
    pub folders: Vec<FolderStatus>,
    /// The membership log heads each device last announced to this one, connected or not:
    /// which spec version it runs (decision 26).
    pub log_heads: BTreeMap<Fingerprint, Vec<LogHash>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    pub device: Fingerprint,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct FolderStatus {
    pub id: String,
    pub path: PathBuf,
    pub state: FolderState,
    /// Scans, steps, fetches or pulls are in progress.
    pub busy: bool,
    /// Content waiting for a peer to fetch it from.
    pub pending_fetches: usize,
    /// Conflict copies this node made since it started.
    pub conflicts: Vec<NfcPath>,
    /// Paths the last scans could not see (mount boundaries, unreadable, NFC twins).
    pub not_scanned: Vec<NfcPath>,
    /// The latest planner reports, oldest first.
    pub reports: Vec<StatusEvent>,
    /// Deletes the delete guard holds until `syncroh folder resume`.
    pub held_deletes: Detail,
    /// This device's changes the policy refused (a receive-only device's edits, say), which
    /// stay local and unsent (decision 47).
    pub unsent: Detail,
    /// Paths where an incoming conflicting edit waits until this device holds the file
    /// (decision 68).
    pub waiting_scan: Detail,
    /// On a send-only device, paths whose incoming changes it did not apply (M2 decision 19).
    pub out_of_sync: Detail,
    /// What the cluster holds and this device cannot store (decision 18), by reason.
    pub not_stored: BTreeMap<NotStored, Detail>,
    /// Counted members that have not acknowledged all of this device's current epoch, which
    /// compacting it waits for (M2 decision 2); empty until the first acknowledgements arrive.
    pub compaction_waits: Vec<Fingerprint>,
    /// Members silent past the spec's absence limit, which compaction no longer waits for (M2
    /// decision 4).
    pub absent: Vec<Fingerprint>,
}

/// Why this device lacks something the cluster holds.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotStored {
    /// The planner does not try.
    Skipped(InvalidReason),
    /// It failed with this error, and is tried again at the next full scan.
    Failed(String),
}

/// How many paths are in some state, and the first [`Detail::SAMPLE`] of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Detail {
    pub count: usize,
    pub sample: Vec<NfcPath>,
}

impl Detail {
    pub const SAMPLE: usize = 10;

    pub(crate) fn of<'a>(paths: impl Iterator<Item = &'a NfcPath>) -> Detail {
        let mut detail = Detail::default();
        for path in paths {
            if detail.sample.len() < Detail::SAMPLE {
                detail.sample.push(path.clone());
            }
            detail.count += 1;
        }
        detail
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderState {
    Running,
    Paused(PauseReason),
    /// The folder is not opened while the whole device is paused
    /// ([`super::Node::set_paused`]).
    DevicePaused,
    /// The folder has saved state, but `.syncroh/identity` in its directory is missing or
    /// names another folder or device, as when the path points at another folder's directory
    /// or at an unmounted disk's mount point; it stays stopped until the directory is right.
    IdentityMismatch,
    /// The folder could not start or hit an error it cannot continue past.
    Failed(String),
}

impl FolderRuntime {
    fn not_stored(&self) -> BTreeMap<NotStored, Detail> {
        let mut paths: BTreeMap<NotStored, Vec<&NfcPath>> = BTreeMap::new();
        let Some(planner) = &self.planner else {
            return BTreeMap::new();
        };
        for (path, reason) in planner.not_stored() {
            paths
                .entry(NotStored::Skipped(reason))
                .or_default()
                .push(path);
        }
        for path in planner.stuck() {
            let error = self.step_errors.get(path).cloned().unwrap_or_default();
            paths
                .entry(NotStored::Failed(error))
                .or_default()
                .push(path);
        }
        paths
            .into_iter()
            .map(|(why, paths)| (why, Detail::of(paths.into_iter())))
            .collect()
    }

    /// Forgets the errors of steps that no longer matter.
    pub(super) fn prune_step_errors(&mut self) {
        if let Some(planner) = &self.planner {
            let stuck: BTreeSet<&NfcPath> = planner.stuck().collect();
            self.step_errors.retain(|path, _| stuck.contains(path));
        }
    }

    pub(super) fn status(&self, members: &[syncroh_core::crypto::Fingerprint]) -> FolderStatus {
        FolderStatus {
            id: self.config.id.clone(),
            path: self.root(),
            state: self.state(),
            busy: !self.is_idle(members),
            pending_fetches: self.fetches.len(),
            conflicts: self.conflicts.clone(),
            not_scanned: self.not_scanned.iter().cloned().collect(),
            reports: self.reports.iter().cloned().collect(),
            held_deletes: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.held_deletes()))
                .unwrap_or_default(),
            unsent: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.unsent()))
                .unwrap_or_default(),
            waiting_scan: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.waiting_scan()))
                .unwrap_or_default(),
            out_of_sync: self
                .planner
                .as_ref()
                .map(|planner| Detail::of(planner.out_of_sync()))
                .unwrap_or_default(),
            not_stored: self.not_stored(),
            compaction_waits: self
                .planner
                .as_ref()
                .map(|planner| planner.compaction_waits())
                .unwrap_or_default(),
            absent: self
                .planner
                .as_ref()
                .map(|planner| planner.absent_members())
                .unwrap_or_default(),
        }
    }
}
