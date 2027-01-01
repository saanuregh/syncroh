// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The name check (decision 18): steps that would create a name, or a symlink, this device
//! cannot hold, and taking those names once it can.

use std::collections::{BTreeMap, BTreeSet};

use std::time::Duration;

use super::limits::lacks_kind;
use super::{Command, DiskState, Planner, StatusEvent, Step};
use crate::guard::DeleteSource;
use crate::index::{FileRecord, LocalState};
use crate::paths::{
    CaseNames, InvalidReason, NfcPath, case_fold, prefixes, refused_name, unrepresentable,
};

/// Whether this device lacks the entry only because of its name.
pub(super) fn lacks_name(local: LocalState) -> bool {
    matches!(local, LocalState::Invalid(_)) && !lacks_kind(local)
}

impl Planner {
    /// What the cluster holds and this device skips, and why (decision 18). Left out are paths
    /// whose step is under way or failed ([`Planner::stuck`]), names in the way of which a delete
    /// is under way, as when a rename changed only the case, and a send-only device's, which
    /// takes nothing.
    pub fn not_stored(&self) -> impl Iterator<Item = (&NfcPath, InvalidReason)> {
        let ending: BTreeSet<String> = self
            .ops
            .iter()
            .filter(|(_, op)| op.frees_name())
            .map(|(path, _)| path)
            .chain(
                self.blocked
                    .iter()
                    .filter(|(_, step)| step.target.deleted)
                    .map(|(path, _)| path),
            )
            .map(|path| case_fold(path.as_str()))
            .collect();
        self.index
            .iter()
            .filter(|(path, entry)| {
                !self.send_only
                    && !entry.record.deleted
                    && !self.ops.contains_key(*path)
                    && !self.failed.contains_key(*path)
            })
            .filter_map(|(path, entry)| match entry.local {
                LocalState::Invalid(reason) => Some((path, reason)),
                _ => None,
            })
            .filter(move |(path, reason)| {
                *reason != InvalidReason::CaseClash
                    || ending.is_empty()
                    || !prefixes(&case_fold(path.as_str())).any(|prefix| ending.contains(prefix))
            })
    }

    /// Takes the skipped names that fit by now: what they clashed with was deleted or renamed,
    /// or the folder moved to another filesystem. Names that clash only with each other all
    /// stay skipped, as when they arrived. A delete of this device's own at such a name becomes
    /// an ordinary one, so the records held unmerged there merge (decision 68). Returns whether
    /// it took any.
    pub(super) fn take_freed_names(&mut self, now: Duration, out: &mut Vec<Command>) -> bool {
        if self.send_only || !std::mem::take(&mut self.names_freed) {
            return false;
        }
        let target = self.config.target;
        let skipped: Vec<NfcPath> = self
            .index
            .iter()
            .filter(|(path, entry)| {
                lacks_name(entry.local)
                    && (!entry.record.deleted || self.unmerged.contains_key(*path))
                    && self.settled(path)
                    && !self.failed.contains_key(*path)
                    && !self.waiting.contains_key(*path)
                    // No delete makes room for these, and there can be many.
                    && !refused_name(path, target)
            })
            .map(|(path, _)| path.clone())
            .collect();
        if skipped.is_empty() {
            return false;
        }
        let invalid = self.invalid_names(self.names_in_use(&[]), skipped.clone());
        let mut steps = Vec::new();
        let mut taken = false;
        for path in skipped {
            if invalid.contains_key(&path) {
                continue;
            }
            let Some(entry) = self.index.get_mut(&path) else {
                continue;
            };
            taken = true;
            if entry.record.deleted {
                entry.local = LocalState::Present;
            } else {
                steps.push(Step::take(entry.record.clone()));
            }
        }
        self.run_steps(now, steps, Some(DeleteSource::Incoming), out);
        taken
    }

    /// Drops steps that would create a name this device cannot hold (decision 18), or a symlink
    /// where it can have none ([`super::limits`]). A conflict copy name that cannot exist falls
    /// back to the trash for a local loser; for a remote one it is skipped, and this device
    /// publishes no resolution, so the content stays on its device. A dropped merge keeps this
    /// device's own record and holds the incoming one unmerged (decision 68). A symlink that
    /// replaces an entry on disk is kept: its step takes that entry away.
    pub(super) fn check_names(&mut self, steps: Vec<Step>, out: &mut Vec<Command>) -> Vec<Step> {
        if self.config.target.holds_every_entry() {
            return steps;
        }
        let creates_target = |planner: &Planner, step: &Step| {
            !step.target.deleted && planner.step_disk(step) == DiskState::Absent
        };
        // An entry of a refused kind claims no name.
        let holdable = |record: &FileRecord| self.refused_kind(record).is_none();
        let mut candidates = Vec::new();
        for step in &steps {
            if creates_target(self, step) && holdable(&step.target) {
                candidates.push(step.target.path.clone());
            }
            candidates.extend(step.keep_old_as.clone());
            let copy = step.remote_copy.as_ref().filter(|copy| holdable(copy));
            candidates.extend(copy.map(|copy| copy.path.clone()));
        }
        let invalid = if candidates.is_empty() {
            BTreeMap::new()
        } else {
            self.invalid_names(self.names_in_use(&steps), candidates)
        };
        let report = |path: &NfcPath, reason: Option<InvalidReason>, out: &mut Vec<Command>| {
            reason.or(invalid.get(path).copied()).inspect(|&reason| {
                out.push(Command::Report(StatusEvent::NameSkipped {
                    path: path.clone(),
                    reason,
                }));
            })
        };
        let mut kept = Vec::new();
        for mut step in steps {
            let publishes_merge = step.resolution;
            if step
                .keep_old_as
                .as_ref()
                .is_some_and(|copy| report(copy, None, out).is_some())
            {
                step.keep_old_as = None;
            }
            if step
                .remote_copy
                .as_ref()
                .is_some_and(|copy| report(&copy.path, self.refused_kind(copy), out).is_some())
            {
                // This device cannot keep the loser, so it does not settle the conflict for
                // everyone: the losing device replaces its file when it takes a resolution.
                // Devices that can hold the copy publish one; this one keeps the merged
                // record unsigned until theirs arrives.
                step.remote_copy = None;
                step.resolution = false;
            }
            if creates_target(self, &step)
                && let Some(reason) =
                    report(&step.target.path, self.refused_kind(&step.target), out)
            {
                // A merge this device cannot create would leave a winner only it knows and
                // fold the other side into its vectors (decision 68): it keeps its own record
                // and holds the incoming one until a record superseding it arrives.
                match self.index.get(&step.target.path).cloned() {
                    Some(own) if publishes_merge => {
                        self.store(own.record, LocalState::Invalid(reason), own.disk_name);
                        self.hold_unmerged(step.source);
                    }
                    _ => self.store(step.target, LocalState::Invalid(reason), None),
                }
                continue;
            }
            kept.push(step);
        }
        kept
    }

    /// The names on disk, among them this device's refused local files and the paths steps
    /// expect to find, and those steps in flight are creating that can exist next to them.
    fn names_in_use(&self, steps: &[Step]) -> Vec<NfcPath> {
        let refused = self
            .unsent
            .iter()
            .filter(|(_, record)| !record.deleted)
            .map(|(path, _)| path);
        // A step that expects something on disk shows a name there even when the index does
        // not, as for a resync step whose record the cluster deleted.
        let under_steps = steps
            .iter()
            .filter(|step| self.step_disk(step) != DiskState::Absent)
            .map(|step| &step.target.path);
        let mut existing: Vec<NfcPath> = self
            .index
            .keys()
            .filter(|path| self.on_disk(path))
            .chain(refused)
            .chain(under_steps)
            .cloned()
            .collect();
        existing.sort();
        existing.dedup();
        // A step in flight creating a name that cannot exist next to the disk, as when the user
        // made a differently spelled parent meanwhile, will fail; it holds no name.
        let landing: Vec<NfcPath> = self
            .ops
            .keys()
            .filter(|path| !existing.contains(path))
            .filter(|path| {
                let mut names = existing.clone();
                names.push((*path).clone());
                !unrepresentable(&names, self.config.target).contains_key(*path)
            })
            .cloned()
            .collect();
        existing.extend(landing);
        existing
    }

    /// The candidate names that cannot exist next to the `existing` ones or each other. A
    /// name that only shares a spelling with existing names stays valid, even when another
    /// candidate clashes with them; candidates that clash only with each other are all invalid.
    fn invalid_names(
        &self,
        existing: Vec<NfcPath>,
        candidates: Vec<NfcPath>,
    ) -> BTreeMap<NfcPath, InvalidReason> {
        let target = self.config.target;
        let (refused, rest): (Vec<NfcPath>, Vec<NfcPath>) = candidates
            .into_iter()
            .partition(|candidate| refused_name(candidate, target));
        let mut invalid: BTreeMap<NfcPath, InvalidReason> = refused
            .into_iter()
            .map(|path| (path, InvalidReason::WindowsName))
            .collect();
        if !target.case_insensitive || rest.is_empty() {
            return invalid;
        }
        let mut names = CaseNames::default();
        for path in &existing {
            names.add(path);
        }
        let (taken, rest): (Vec<NfcPath>, Vec<NfcPath>) =
            rest.into_iter().partition(|path| names.clash(path));
        for path in &rest {
            names.add(path);
        }
        let among_themselves = rest.iter().filter(|path| names.clash(path)).cloned();
        invalid.extend(
            taken
                .into_iter()
                .chain(among_themselves)
                .map(|path| (path, InvalidReason::CaseClash)),
        );
        invalid
    }
}
