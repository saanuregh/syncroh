// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The name check (decision 18): steps that would create a name this device cannot hold.

use std::collections::BTreeMap;

use super::{Command, DiskState, Planner, StatusEvent, Step, Target};
use crate::index::LocalState;
use crate::paths::{InvalidReason, NfcPath, unrepresentable};

impl Planner {
    /// Drops steps that would create a name this device cannot hold (decision 18), counting
    /// the names on disk and those steps in flight are creating. A conflict copy name that
    /// cannot exist falls back to the trash for a local loser and is skipped for a remote one,
    /// whose content stays on its device.
    pub(super) fn check_names(&mut self, steps: Vec<Step>, out: &mut Vec<Command>) -> Vec<Step> {
        if self.config.target == Target::default() {
            return steps;
        }
        let creates_target = |planner: &Planner, step: &Step| {
            !step.target.deleted && planner.step_disk(step) == DiskState::Absent
        };
        let mut candidates = Vec::new();
        for step in &steps {
            if creates_target(self, step) {
                candidates.push(step.target.path.clone());
            }
            candidates.extend(step.keep_old_as.clone());
            candidates.extend(step.remote_copy.as_ref().map(|copy| copy.path.clone()));
        }
        if candidates.is_empty() {
            return steps;
        }
        let existing: Vec<NfcPath> = self
            .index
            .keys()
            .filter(|path| self.on_disk(path))
            .chain(self.ops.keys())
            .cloned()
            .collect();
        let invalid = self.invalid_names(existing, candidates);
        let report = |path: &NfcPath, out: &mut Vec<Command>| {
            invalid.get(path).map(|&reason| {
                out.push(Command::Report(StatusEvent::NameSkipped {
                    path: path.clone(),
                    reason,
                }));
                reason
            })
        };
        let mut kept = Vec::new();
        for mut step in steps {
            if step
                .keep_old_as
                .as_ref()
                .is_some_and(|copy| report(copy, out).is_some())
            {
                step.keep_old_as = None;
            }
            if step
                .remote_copy
                .as_ref()
                .is_some_and(|copy| report(&copy.path, out).is_some())
            {
                step.remote_copy = None;
            }
            if creates_target(self, &step)
                && let Some(reason) = report(&step.target.path, out)
            {
                self.store(step.target, LocalState::Invalid(reason), None);
                continue;
            }
            kept.push(step);
        }
        kept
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
        let with = |extra: &[NfcPath]| {
            let mut names = existing.clone();
            names.extend_from_slice(extra);
            unrepresentable(&names, target)
        };
        let flagged: Vec<NfcPath> = {
            let all = with(&candidates);
            candidates
                .into_iter()
                .filter(|candidate| all.contains_key(candidate))
                .collect()
        };
        let mut invalid = BTreeMap::new();
        let mut rest = Vec::new();
        for candidate in flagged {
            match with(std::slice::from_ref(&candidate)).get(&candidate) {
                Some(&reason) => {
                    invalid.insert(candidate, reason);
                }
                None => rest.push(candidate),
            }
        }
        let among_themselves = with(&rest);
        for candidate in rest {
            if let Some(&reason) = among_themselves.get(&candidate) {
                invalid.insert(candidate, reason);
            }
        }
        invalid
    }
}
