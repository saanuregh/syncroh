// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Entries that arrive for history this device pruned (plan M2 decision 13).
//!
//! In a log that starts from a snapshot, an entry whose parent this device pruned (or is the
//! snapshot's head) was made concurrently with the snapshot: a late entry. It is checked
//! against the state at the snapshot and stored without parents, so it forms a fork branch
//! like any concurrent entry (decision 50), when it is root-signed or a revocation (an
//! `AdminRevoke`, or a spec update that only removes) by the root or an admin at the snapshot.
//! Any other late entry whose signatures verify is refused, and cluster changes freeze until
//! a merge that names it arrives. An entry whose signers are not the root or admins at the snapshot, or whose
//! parent this device never held, cannot be checked here and is ignored; on a device that
//! still holds its history it is inert or freezes cluster changes, and the merge that resolves
//! that arrives here as a merge whose other parent is missing, which is checked on its first
//! parent alone.

use super::arrival::Prepared;
use super::rules::{authorities, check_signatures};
use super::threshold::{node_approvals, removals_only};
use super::{
    Entry, EntryBody, Log, LogError, LogHash, MAX_ENTRIES, MAX_EXEMPT_ENTRIES, MAX_SIDE_ENTRIES,
};
use crate::spec::ClusterSpec;

pub(super) enum Place {
    /// Indices of the entry's stored parents.
    Parents(Vec<usize>),
    Late,
    Unplaced,
}

impl Log {
    /// Whether the entry with this hash is stored, pruned, or carried by the snapshot.
    pub(super) fn knows(&self, hash: &LogHash) -> bool {
        self.index.contains_key(hash)
            || self.pruned.contains(hash)
            || self
                .base
                .as_ref()
                .is_some_and(|base| base.carried.contains(hash))
    }

    /// Where `entry` goes. In a log from genesis every parent must be stored. In a log from a
    /// snapshot, a missing first parent makes a late entry when this device pruned it (or
    /// `stored`: it accepted the entry before). A merge whose other parent is missing builds
    /// on its first parent alone in a log from a snapshot, and in any log when it names a
    /// refused entry.
    pub(super) fn place(&self, entry: &Entry, stored: bool) -> Result<Place, LogError> {
        let snapshot_log = self.base.is_some();
        let Some(&first) = self.index.get(&entry.parent) else {
            let late = stored || self.pruned.contains(&entry.parent);
            return match (snapshot_log, &entry.body) {
                (false, _) => Err(LogError::UnknownParent(entry.parent)),
                (true, EntryBody::Snapshot { .. }) => Ok(Place::Unplaced),
                (true, _) if late => Ok(Place::Late),
                (true, _) => Ok(Place::Unplaced),
            };
        };
        let mut parents = vec![first];
        if let EntryBody::Merge { other_parent, .. } = &entry.body {
            match self.index.get(other_parent) {
                Some(&other) => parents.push(other),
                None if snapshot_log || self.refused_late.contains(other_parent) => {}
                None => return Err(LogError::UnknownParent(*other_parent)),
            }
        }
        Ok(Place::Parents(parents))
    }

    pub(super) fn prepare_late(&self, entry: Entry, hash: LogHash) -> Result<Prepared, LogError> {
        let base = &self.nodes[0].state;
        let mut allowed = authorities(base, &base.effective());
        if let EntryBody::RootRotate { new_root } = &entry.body {
            allowed.insert(new_root.fingerprint(), new_root.clone());
        }
        if check_signatures(&entry, hash, &allowed).is_err() {
            return Ok(Prepared::Unplaced);
        }
        if matches!(entry.body, EntryBody::Merge { .. }) {
            return Ok(Prepared::Refused(hash));
        }
        self.check_caps(&entry.body, 0, false)?;
        let accepted = self
            .build_node(entry, hash, Vec::new(), &[0])
            .ok()
            .filter(|node| {
                (node.root_signed || revocation(&node.entry.body, &base.spec))
                    && node_approvals(node).complete()
            });
        Ok(match accepted {
            Some(node) => Prepared::Node(Box::new(node), false),
            None => Prepared::Refused(hash),
        })
    }

    /// Refuses an entry over the caps, except that a revocation or a snapshot may use the
    /// headroom of [`MAX_EXEMPT_ENTRIES`] beyond either cap.
    pub(super) fn check_caps(
        &self,
        body: &EntryBody,
        parent: usize,
        extends_head: bool,
    ) -> Result<(), LogError> {
        let exempt = matches!(body, EntryBody::Snapshot { .. })
            || revocation(body, &self.nodes[parent].state.spec);
        let headroom = if exempt { MAX_EXEMPT_ENTRIES } else { 0 };
        if self.nodes.len() >= MAX_ENTRIES + headroom {
            return Err(LogError::TooManyEntries);
        }
        let side_entries = self.nodes.len() - self.nodes[self.head].ancestors.count();
        if !extends_head && side_entries >= MAX_SIDE_ENTRIES + headroom {
            return Err(LogError::TooManySideEntries);
        }
        Ok(())
    }

    /// Whether a late entry was refused since the last merge, which freezes cluster changes.
    pub fn history_conflict(&self) -> bool {
        !self.refused_late.is_empty()
    }

    /// A refused late entry, if any; a merge naming it lifts the freeze it caused.
    pub fn refused_late(&self) -> Option<LogHash> {
        self.refused_late.first().copied()
    }

    /// Records a late entry the transport's log refused, so a log rebuilt from the store
    /// freezes cluster changes too.
    pub fn note_refused(&mut self, hash: LogHash) {
        self.refused_late.insert(hash);
    }

    /// What `cluster apply` merges with while cluster changes are frozen: the first other
    /// live head (so more than two branches merge two at a time), or else a refused late
    /// entry; `None` when nothing is frozen.
    pub fn merge_target(&self) -> Option<LogHash> {
        let other_head = self
            .fork()
            .and_then(|fork| fork.other_heads.first().copied());
        other_head.or_else(|| self.refused_late())
    }

    /// The next change for `spec` on this device's head: a merge with
    /// [`Log::merge_target`] while cluster changes are frozen, otherwise a spec update.
    pub fn spec_change(&self, spec: ClusterSpec) -> EntryBody {
        match self.merge_target() {
            Some(other_parent) => EntryBody::Merge { other_parent, spec },
            None => EntryBody::SpecUpdate { spec },
        }
    }
}

/// An admin revocation, or a spec update that only removes (`threshold::removals_only`).
fn revocation(body: &EntryBody, parent: &ClusterSpec) -> bool {
    match body {
        EntryBody::AdminRevoke { .. } => true,
        EntryBody::SpecUpdate { spec } => removals_only(parent, spec),
        _ => false,
    }
}
