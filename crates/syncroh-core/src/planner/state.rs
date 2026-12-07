// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Saving a planner's state and rebuilding a planner from it.

use std::sync::Arc;

use super::{
    AuthorProgress, AuthorState, ClonedAuthor, Command, Held, PauseReason, Phase, Planner,
    PlannerConfig, PlannerState, ScanScope,
};
use crate::crypto::SigningKey;
use crate::guard::DeleteGuard;
use crate::index::FileRecord;
use crate::spec::EffectiveSpec;

impl Planner {
    /// Rebuilds a planner from saved state. Nothing touches the disk until the returned
    /// commands are answered: a full rescan, or the rest of an interrupted pull. A guard that
    /// was paused is reported paused again and keeps holding deletes until confirmed. A
    /// policy that does not load is reported here, as [`Planner::new`] would on its first
    /// event.
    pub fn restore(
        mut config: PlannerConfig,
        key: Arc<SigningKey>,
        spec: &EffectiveSpec,
        state: PlannerState,
    ) -> (Planner, Vec<Command>) {
        config.epoch = state.epoch;
        let guard_settings = config.guard;
        let mut planner = Planner::new(config, key, spec);
        let mut commands = std::mem::take(&mut planner.queued_reports);
        planner.next_seq = state.next_seq;
        for author in state.progress {
            planner
                .progress
                .entry(author.author)
                .or_default()
                .insert(author.progress.epoch, author.progress.next_seq);
        }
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
        for record in state.issued {
            planner.issued.insert(record.sequence, record);
        }
        planner.cloned_authors = state
            .cloned_authors
            .into_iter()
            .map(|cloned| cloned.author)
            .collect();
        planner.guard = DeleteGuard::restore(guard_settings, state.guard);
        for path in state.held_local_deletes {
            planner.held.insert(path, Held::LocalDelete);
        }
        planner.resync_paths = state.resync_paths.into_iter().collect();
        for record in state.out_of_sync {
            let path = record.path.clone();
            if planner.send_only {
                planner.out_of_sync.entry(path).or_default().push(record);
            } else {
                // The spec stopped making this device send-only while it was down.
                planner.waiting.entry(path).or_default().push(record);
            }
        }
        if planner.send_only {
            planner.hold_waiting();
        }
        planner.refused = state.refused_batches;
        planner.restore_copy_waits(state.copy_waits);
        if state.cloned_identity {
            planner.phase = Phase::Stopped;
            planner.cloned_identity = true;
            commands.push(Command::PauseFolder(PauseReason::ClonedIdentity));
            return (planner, commands);
        }
        if let Some(source) = planner.guard.paused_by() {
            commands.push(Command::PauseFolder(PauseReason::DeleteGuard(source)));
        }
        if state.resyncing {
            planner.phase = Phase::Pulling;
            commands.push(Command::RequestBatches(planner.batch_request()));
        } else {
            commands.push(Command::Rescan(ScanScope::Full));
        }
        (planner, commands)
    }

    pub fn state(&self) -> PlannerState {
        let mut pending: Vec<FileRecord> = self
            .waiting
            .values()
            .flatten()
            .chain(self.failed.values().flat_map(|failed| &failed.records))
            .chain(self.ops.values().filter_map(|op| op.source.as_ref()))
            .chain(self.blocked.values().map(|step| &step.source))
            .chain(self.unmerged_records())
            .chain(self.held.values().filter_map(|held| match held {
                Held::Remote(step) => Some(&step.source),
                Held::LocalDelete => None,
            }))
            .cloned()
            .collect();
        // Records move between waiting, failed and in flight as steps are tried; a canonical
        // order keeps the saved state the same while nothing changed.
        pending.sort_by_cached_key(|record| {
            (
                record.path.clone(),
                postcard::to_allocvec(record).unwrap_or_default(),
            )
        });
        let held_local_deletes = self
            .held
            .iter()
            .filter(|(_, held)| matches!(held, Held::LocalDelete))
            .map(|(path, _)| path.clone())
            .collect();
        PlannerState {
            epoch: self.config.epoch,
            next_seq: self.next_seq,
            progress: self
                .progress
                .iter()
                .flat_map(|(&author, epochs)| {
                    epochs.iter().map(move |(&epoch, &next_seq)| AuthorState {
                        author,
                        progress: AuthorProgress { epoch, next_seq },
                    })
                })
                .collect(),
            entries: self.index.values().cloned().collect(),
            unsent: self.unsent.values().cloned().collect(),
            pending,
            resyncing: self.pulling_after_reset(),
            issued: self.issued.values().cloned().collect(),
            cloned_identity: self.cloned_identity,
            cloned_authors: self
                .cloned_authors
                .iter()
                .map(|&author| ClonedAuthor { author })
                .collect(),
            guard: self.guard.state(),
            held_local_deletes,
            resync_paths: self.resync_paths.iter().cloned().collect(),
            refused_batches: self.refused.clone(),
            copy_waits: self.saved_copy_waits(),
            out_of_sync: self.out_of_sync_records().cloned().collect(),
        }
    }
}
