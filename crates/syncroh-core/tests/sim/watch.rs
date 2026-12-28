// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Invariants checked while the simulation runs, after every event: vectors, progress and
//! acknowledgements never regress, acknowledgements never pass progress, and a paused delete
//! guard lets no delete out.

use std::collections::BTreeMap;

use crate::planner_support::*;
use crate::sim::Sim;

impl Sim {
    /// Vectors never regress, and neither does progress, except when a spec change rewinds an
    /// author to a batch this node refused as unauthorized, to fetch it again.
    pub(crate) fn check_monotonic(&mut self, node: usize, spec_change: bool) {
        let state = self.nodes[node].planner.state();
        let name = self.nodes[node].name;
        let steps = self.steps;
        let mut broken = Vec::new();
        // What the node knows of a path: its index record merged with the records still
        // pending or held out of sync there. First sync stores a local record concurrent with
        // the cluster's one while that one waits in the step, so the index record alone may
        // dip.
        let mut known: BTreeMap<NfcPath, VersionVector> = BTreeMap::new();
        for record in state
            .entries
            .iter()
            .map(|entry| &entry.record)
            .chain(&state.pending)
            .chain(&state.out_of_sync)
        {
            let merged = known
                .get(&record.path)
                .map_or(record.version.clone(), |version| {
                    version.merge(&record.version)
                });
            known.insert(record.path.clone(), merged);
        }
        broken.extend(self.note_forgotten(node, &known));
        let seen = &mut self.nodes[node].seen_versions;
        for (path, version) in &known {
            if let Some(before) = seen.get(path)
                && !before.seen_by(version)
            {
                broken.push(format!(
                    "[{steps}] {name}: version of {path} went from {before:?} to {version:?}"
                ));
            }
            let merged = seen
                .get(path)
                .map_or(version.clone(), |before| before.merge(version));
            seen.insert(path.clone(), merged);
        }
        let seen_now = self.nodes[node].planner.batch_request().seen;
        let refused = &self.nodes[node].refused;
        let rewinds =
            |author, epoch, next_seq| spec_change && refused.contains(&(author, epoch, next_seq));
        let mut allowed = Vec::new();
        for (author, epochs) in &seen_now {
            for now in epochs {
                if rewinds(*author, now.epoch, now.next_seq) {
                    allowed.push((*author, now.epoch));
                }
            }
        }
        broken.extend(self.check_acknowledged(node, &seen_now));
        let progress = &mut self.nodes[node].seen_progress;
        for (author, epochs) in seen_now {
            for now in epochs {
                let key = (author, now.epoch);
                if let Some(&before) = progress.get(&key)
                    && now.next_seq < before
                    && !allowed.contains(&key)
                {
                    broken.push(format!(
                        "{name}: progress for an author in epoch {} went from {before} to {}",
                        now.epoch, now.next_seq
                    ));
                }
                progress.insert(key, now.next_seq);
            }
        }
        self.violations.extend(broken);
    }

    /// What the node acknowledges (M2 decision 3) never passes what it received (`seen`, from
    /// its batch request), and never goes back within the node's epoch.
    fn check_acknowledged(
        &mut self,
        node: usize,
        seen: &BTreeMap<Fingerprint, Vec<AuthorProgress>>,
    ) -> Vec<String> {
        let entry = &mut self.nodes[node];
        let (name, own_epoch) = (entry.name, entry.planner.epoch());
        let mut broken = Vec::new();
        for (author, epoch, next) in entry.planner.committed_progress() {
            let received = seen
                .get(&author)
                .and_then(|epochs| epochs.iter().find(|p| p.epoch == epoch))
                .map_or(1, |p| p.next_seq);
            if next > received {
                broken.push(format!(
                    "{name}: acknowledged {next} in epoch {epoch} but received up to {received}"
                ));
            }
            let before = entry
                .seen_committed
                .insert((own_epoch, author, epoch), next);
            if before.is_some_and(|before| next < before) {
                broken.push(format!(
                    "{name}: acknowledgement in epoch {epoch} went from {before:?} to {next}"
                ));
            }
        }
        broken
    }

    /// While the guard holds a node's deletes, the node neither trashes an entry (but one a
    /// symlink it cannot create replaces, which is no delete) nor sends a
    /// delete by its own user (a tombstone whose content vector is its whole vector, unlike a
    /// resolution's, which adds a bump).
    pub(crate) fn check_guard_hold(&mut self, node: usize, command: &Command) {
        let entry = &self.nodes[node];
        if !entry.guard_hold {
            return;
        }
        let me = DeviceShort::of(&entry.planner_me());
        let broken = match command {
            Command::MoveToTrash(plan) => {
                let replaced = entry.planner.state().pending.iter().any(|record| {
                    record.path == plan.path && record.kind == Kind::Symlink && !record.deleted
                });
                (!replaced).then(|| format!("trashed {}", plan.path))
            }
            Command::SendBatch(batch) => batch
                .records
                .iter()
                .find(|record| {
                    record.deleted
                        && record.modified_by == me
                        && record.content_version == record.version
                })
                .map(|record| format!("sent a delete of {}", record.path)),
            _ => None,
        };
        if let Some(broken) = broken {
            let violation = format!(
                "[{}] {}: {broken} while the delete guard was paused",
                self.steps, entry.name
            );
            self.violations.push(violation);
        }
    }
}
