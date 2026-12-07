// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Approval thresholds (plan M2 decisions 10-12). An admin-signed entry is held to one when it
//! has entry version 2 or later, or sits on a branch whose `min_version` is 2 or later, where
//! every member runs M2; M1 entries on M1 branches keep the one-signature rule.
//!
//! - Revoking an admin needs min(M, admins - 1) of the other effective admins.
//! - A spec update that only removes, and removes one or more effective admins (from `admins`,
//!   or with their devices), needs min(M, admins - 1), but at least 1, of the admins it keeps,
//!   however many it removes, so removing several at once is never easier than removing one;
//!   with too few kept, only the root can make it. In a cluster of two admins either one can
//!   remove the other alone: min(M, 2 - 1) is 1.
//! - Any other spec update that only removes devices, folder members or whole folders needs
//!   one admin, as does revoking a certificate whose holder is not an effective admin.
//! - Everything else needs M, the parent spec's `approvals`, counted as distinct effective
//!   admins (never ones it removes). With fewer effective admins than M, only the root can
//!   make such a change.
//! - The root's signature alone always suffices.

use std::collections::{BTreeMap, BTreeSet};

use super::arrival::Prepared;
use super::{Entry, EntryBody, Log, LogError, Node};
use crate::crypto::Fingerprint;
use crate::spec::{ClusterSpec, FolderEntry};

/// The entry version, and the `min_version`, from which entries are held to thresholds.
pub const THRESHOLD_VERSION: u32 = 2;

/// What an entry needs: `required` signatures from `eligible` signers, or the root's.
#[derive(Clone, Debug)]
pub(super) struct Threshold {
    pub(super) required: usize,
    /// Effective admins at the parent, without the admins the entry revokes or removes.
    pub(super) eligible: BTreeSet<Fingerprint>,
}

/// How many of the approvals an entry needs it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approvals {
    /// Distinct effective admins that signed and count toward `required`.
    pub signed: usize,
    pub required: usize,
    pub root_signed: bool,
}

impl Approvals {
    pub fn complete(&self) -> bool {
        self.root_signed || self.signed >= self.required
    }

    /// Admin signatures still needed; 0 once complete.
    pub fn missing(&self) -> usize {
        if self.root_signed {
            0
        } else {
            self.required.saturating_sub(self.signed)
        }
    }
}

/// Whether `entry`, on a branch whose spec is `parent`, is held to a threshold.
pub(super) fn enforced(entry: &Entry, parent: &ClusterSpec) -> bool {
    entry.version >= THRESHOLD_VERSION || parent.min_version >= THRESHOLD_VERSION
}

/// The threshold of `body` on a branch whose spec is `parent`, with these effective admins
/// and `approvals` (the larger of two merged branches').
pub(super) fn threshold(
    body: &EntryBody,
    parent: &ClusterSpec,
    admins: &BTreeSet<Fingerprint>,
    approvals: u32,
) -> Threshold {
    let m = usize::try_from(approvals).unwrap_or(usize::MAX);
    let mut eligible = admins.clone();
    let required = match body {
        EntryBody::AdminRevoke { device } if eligible.remove(device) => m.min(eligible.len()),
        EntryBody::AdminRevoke { .. } => 1,
        EntryBody::SpecUpdate { spec } => {
            let kept = admin_fingerprints(spec);
            let before = eligible.len();
            eligible.retain(|admin| kept.contains(admin));
            let removes_admins = eligible.len() < before;
            match (removals_only(parent, spec), removes_admins) {
                (true, true) => m.min(before - 1).max(1),
                (true, false) => 1,
                (false, _) => m,
            }
        }
        _ => m,
    };
    Threshold { required, eligible }
}

/// The fingerprints of the devices `spec` names as admins.
fn admin_fingerprints(spec: &ClusterSpec) -> BTreeSet<Fingerprint> {
    spec.admins
        .iter()
        .filter_map(|name| spec.device(name).map(|device| device.fingerprint))
        .collect()
}

impl Threshold {
    pub(super) fn approvals<'a>(
        &self,
        signers: impl IntoIterator<Item = &'a Fingerprint>,
        root_signed: bool,
    ) -> Approvals {
        Approvals {
            signed: signers
                .into_iter()
                .filter(|signer| self.eligible.contains(signer))
                .count(),
            required: self.required,
            root_signed,
        }
    }
}

/// Whether `after` differs from `before` only by removed devices, admins, folder members
/// (direct `devices` entries) and whole folders, plus the `receive_only` and `send_only`
/// entries those removals force out, and the raise to [`THRESHOLD_VERSION`] that [`Entry::with_approvals`]
/// makes. Any other difference, even one that restricts, is not a removal.
pub fn removals_only(before: &ClusterSpec, after: &ClusterSpec) -> bool {
    let same_settings = before.format == after.format
        && before.approvals == after.approvals
        && before.absence_limit_days == after.absence_limit_days
        && after.min_version <= before.min_version.max(THRESHOLD_VERSION)
        && before.policies == after.policies;
    let devices = after
        .devices
        .iter()
        .all(|device| before.device(&device.name) == Some(device));
    let admins = after
        .admins
        .iter()
        .all(|admin| before.admins.contains(admin));
    let old_folders: BTreeMap<&str, &FolderEntry> = before
        .folders
        .iter()
        .map(|folder| (folder.id.as_str(), folder))
        .collect();
    let folders = after.folders.iter().all(|folder| {
        old_folders
            .get(folder.id.as_str())
            .is_some_and(|old| folder_removals_only(after, old, folder))
    });
    same_settings && devices && admins && folders
}

fn folder_removals_only(after: &ClusterSpec, old: &FolderEntry, new: &FolderEntry) -> bool {
    let member = |name: &String| {
        new.devices.contains(name)
            || after
                .device(name)
                .is_some_and(|device| device.groups.iter().any(|g| new.groups.contains(g)))
    };
    let forced_out_only = |old: &[String], new: &[String]| {
        new.iter().all(|name| old.contains(name))
            && old.iter().all(|name| new.contains(name) || !member(name))
    };
    old.groups == new.groups
        && new.devices.iter().all(|name| old.devices.contains(name))
        && forced_out_only(&old.receive_only, &new.receive_only)
        && forced_out_only(&old.send_only, &new.send_only)
}

impl Log {
    /// Checks `entry` as a proposal for the next entry: it builds on this device's head, may
    /// be created now (cluster changes are not frozen), passes every check
    /// [`Log::accept`] makes except the threshold, and every signature verifies and comes
    /// from the root or an effective admin. Returns how many approvals it holds.
    pub fn check_proposal(&self, entry: &Entry) -> Result<Approvals, LogError> {
        if entry.parent != self.head() {
            return Err(LogError::NotOnHead(entry.parent));
        }
        self.check_unfrozen(&entry.body)?;
        match self.prepare(entry.clone(), false)? {
            Prepared::Node(node, _) => Ok(node_approvals(&node)),
            Prepared::Known => Err(LogError::AlreadyInLog),
            Prepared::Refused(_) | Prepared::Unplaced => Err(LogError::NotOnHead(entry.parent)),
        }
    }
}

/// The approvals a prepared entry holds; one signature counts for an entry not held to a
/// threshold.
pub(super) fn node_approvals(node: &Node) -> Approvals {
    match &node.threshold {
        Some(threshold) => threshold.approvals(&node.signers, node.root_signed),
        None => Approvals {
            signed: usize::from(!node.signers.is_empty()),
            required: 1,
            root_signed: node.root_signed,
        },
    }
}
