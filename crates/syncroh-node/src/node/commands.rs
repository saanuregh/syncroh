// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Executing planner commands.
//!
//! Order within one `handle` call's commands: a `RaiseEpoch` is stored first; then, if any
//! `SendBatch` is present, the planner state taken after the call is stored together with
//! every batch in one durable commit; only then do the commands run in order. Sends only queue
//! (`Session::send_batch` never waits), so the loop never waits on a peer. If the store
//! refuses the commit, nothing is sent and the folder stops with the error, since its planner
//! now believes batches were published that no peer can ever get.
//!
//! Disk steps run on blocking threads and answer with `Applied` or `ApplyFailed`; a conflict
//! copy storage made under a fresh name is scanned so it gets published. Fetches are in
//! `fetches.rs`.

use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::{Kind, SignedBatch};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{
    Command, Event, MetadataPlan, OldFile, ReplacePlan, StatusEvent, TrashPlan,
};
use tracing::{debug, error, info, warn};

use super::locator::{content_place, path_record};
use super::run::{Engine, Internal};
use super::scans::ScanOrigin;
use crate::storage::{StepOutcome, StorageError};
use crate::transport::blocking;
use crate::transport::{ContentPlace, PathRecord};

enum Step {
    Replace(ReplacePlan),
    Trash(TrashPlan),
    Metadata(MetadataPlan),
}

impl Step {
    fn path(&self) -> &NfcPath {
        match self {
            Step::Replace(plan) => &plan.record.path,
            Step::Trash(plan) => &plan.path,
            Step::Metadata(plan) => &plan.path,
        }
    }

    /// The file content a replace step puts in place, and where.
    fn content(&self) -> Option<Placed> {
        match self {
            Step::Replace(plan) if plan.record.kind == Kind::File && !plan.record.deleted => {
                Some(Placed {
                    content: plan.record.content?,
                    place: content_place(&plan.record.path, &plan.record),
                    record: path_record(&plan.record),
                })
            }
            _ => None,
        }
    }

    fn planned_copy(&self) -> bool {
        match self {
            Step::Replace(plan) => matches!(plan.old, OldFile::ConflictCopy(_)),
            Step::Trash(plan) => matches!(plan.old, OldFile::ConflictCopy(_)),
            Step::Metadata(_) => false,
        }
    }
}

/// File content a replace step puts in place: where, and from which record.
pub(super) struct Placed {
    pub(super) content: [u8; 32],
    pub(super) place: ContentPlace,
    pub(super) record: PathRecord,
}

/// What a finished disk step reports besides its outcome.
pub(super) struct StepDone {
    pub(super) path: NfcPath,
    pub(super) planned_copy: bool,
    pub(super) content: Option<Placed>,
}

impl Engine {
    pub(super) async fn execute(&mut self, folder: &str, commands: Vec<Command>) {
        if commands.is_empty() {
            return;
        }
        let mut raised = false;
        for command in &commands {
            if let Command::RaiseEpoch { seen, epoch } = command {
                if let Err(message) = self.raise_epoch(folder, *seen, *epoch).await {
                    self.fail_folder(folder, message);
                    return;
                }
                raised = true;
            }
        }
        let batches: Vec<SignedBatch> = commands
            .iter()
            .filter_map(|command| match command {
                Command::SendBatch(batch) => Some(batch.clone()),
                _ => None,
            })
            .collect();
        if !batches.is_empty() {
            if let Err(message) = self.save_with_batches(folder, batches).await {
                self.fail_folder(folder, message);
                return;
            }
        } else if raised {
            self.save_folder(folder).await;
        }
        let mut refused = Vec::new();
        for command in commands {
            match command {
                Command::RequestBlocks(request) => self.fetch(folder, request),
                Command::CancelFetch { content } => self.cancel_fetch(folder, content),
                Command::Replace(plan) => match self.refused_placement(folder, &plan) {
                    Some(content) => {
                        refused.push(content);
                        let path = plan.record.path;
                        self.pending
                            .push_back((folder.to_owned(), Event::ApplyFailed { path }));
                    }
                    None => self.step(folder, Step::Replace(plan)),
                },
                Command::MoveToTrash(plan) => self.step(folder, Step::Trash(plan)),
                Command::SetMetadata(plan) => self.step(folder, Step::Metadata(plan)),
                Command::Rescan(scope) => {
                    self.queue_scan(folder, scope, ScanOrigin::Required);
                }
                Command::SendBatch(batch) => self.broadcast(batch),
                Command::RequestBatches(_) => self.start_pull(folder, None),
                Command::RaiseEpoch { .. } => {}
                Command::PauseFolder(reason) => {
                    if let Some(runtime) = self.folders.get_mut(folder) {
                        runtime.pause = Some(reason);
                    }
                    match reason {
                        syncroh_core::planner::PauseReason::ClonedIdentity => error!(
                            folder,
                            "another device signs with this device's identity; the folder stopped"
                        ),
                        _ => warn!(folder, ?reason, "folder paused"),
                    }
                }
                Command::Report(event) => self.report(folder, event),
            }
        }
        // After every command ran, so a refused step does not drop content another step of
        // the same turn still writes.
        for content in refused {
            self.discard_unwanted(folder, content);
        }
    }

    /// The fetched content `plan` would write, when it must not be written there: content
    /// obtained for another path goes only where the record's author may read that path
    /// (plan M5 decision 7). The planner hears `ApplyFailed` and sets the record aside.
    fn refused_placement(&self, folder: &str, plan: &ReplacePlan) -> Option<[u8; 32]> {
        let record = &plan.record;
        if record.kind != Kind::File || record.deleted {
            return None;
        }
        let content = record.content?;
        let obtained = self
            .folders
            .get(folder)
            .and_then(|runtime| runtime.obtained.get(&content));
        let allowed = obtained.is_some_and(|from| {
            (from.folder == folder && from.path == record.path)
                || self
                    .transport
                    .author_may_read(record.modified_by, &from.folder, &from.path)
        });
        if allowed {
            return None;
        }
        warn!(
            folder,
            path = %record.path,
            from = ?obtained,
            "not writing content obtained for a path the record's author may not read"
        );
        Some(content)
    }

    /// Records a planner report; a path reported as not scanned is logged once until a full
    /// scan no longer reports it.
    fn report(&mut self, folder: &str, event: StatusEvent) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if let StatusEvent::NotScanned { path } = &event {
            let new = runtime.not_scanned.insert(path.clone())
                && !runtime.not_scanned_before.contains(path);
            if !new {
                return;
            }
        }
        info!(folder, ?event, "folder report");
        runtime.record(event);
    }

    /// Stores the epoch a planner moved to; every other folder resets onto it, because the
    /// store has one epoch per device and a saved state on an older epoch counts as stale. The
    /// new epoch is also above every folder's own, which compaction may have raised past the
    /// store's (M2 decision 2), so no folder signs again in an epoch it used.
    async fn raise_epoch(&mut self, folder: &str, seen: u64, epoch: u64) -> Result<(), String> {
        let store = self.store.clone();
        let past = self
            .folders
            .values()
            .filter_map(|runtime| runtime.planner.as_ref().map(|planner| planner.epoch()))
            .fold(seen, u64::max);
        let stored = blocking(move || store.bump_epoch_past(past))
            .await
            .map_err(|error| format!("storing a new epoch failed: {error}"))?;
        info!(
            folder,
            seen,
            epoch = stored,
            "device epoch raised; resetting every folder onto it"
        );
        for (id, runtime) in &self.folders {
            if runtime.planner.is_some() && (id != folder || stored != epoch) {
                self.pending
                    .push_back((id.clone(), Event::IndexReset { epoch: stored }));
            }
        }
        Ok(())
    }

    /// The write-ahead step of `Command::SendBatch`.
    async fn save_with_batches(
        &mut self,
        folder: &str,
        batches: Vec<SignedBatch>,
    ) -> Result<(), String> {
        // The batches came from this folder's planner in this turn, so both must exist.
        let Some(planner) = self
            .folders
            .get_mut(folder)
            .and_then(|runtime| runtime.planner.as_ref())
        else {
            return Err("batches to send but no planner to save".to_owned());
        };
        let state = planner.state();
        self.locator.set(folder, planner, &state.entries);
        if let Some(runtime) = self.folders.get_mut(folder) {
            runtime.dirty = false;
        }
        let (store, id) = (self.store.clone(), folder.to_owned());
        blocking(move || store.save_folder_state_with_batches(&id, &state, &batches))
            .await
            .map_err(|error| format!("storing batches before sending failed: {error}"))
    }

    pub(super) fn fail_folder(&mut self, folder: &str, message: String) {
        error!(folder, message, "folder stopped");
        if let Some(runtime) = self.folders.get_mut(folder) {
            runtime.planner = None;
            runtime.error = Some(message);
            runtime.stop_watching();
            runtime.scan_queue.clear();
            runtime.fetches.clear();
            runtime.round = None;
        }
        self.transport.remove_folder(folder);
        self.locator.remove(folder);
        self.peers.forget_folder(folder);
    }

    fn step(&mut self, folder: &str, step: Step) {
        if self.stopping.is_some() {
            return;
        }
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        let Some(handle) = runtime.handle.clone() else {
            return;
        };
        let path = step.path().clone();
        runtime.steps.insert(path.clone());
        let (planned_copy, content) = (step.planned_copy(), step.content());
        if let Some(placed) = &content {
            *runtime.content_steps.entry(placed.content).or_insert(0) += 1;
        }
        let (internal, folder, generation) =
            (self.internal.clone(), folder.to_owned(), runtime.generation);
        tokio::task::spawn_blocking(move || {
            let outcome = match &step {
                Step::Replace(plan) => handle.replace(plan),
                Step::Trash(plan) => handle.trash(plan),
                Step::Metadata(plan) => handle.set_metadata(plan).map(|()| StepOutcome {
                    trashed: None,
                    conflict_copy: None,
                }),
            };
            let _ = internal.send(Internal::Stepped {
                folder,
                generation,
                path,
                planned_copy,
                content,
                outcome,
            });
        });
    }

    pub(super) async fn on_stepped(
        &mut self,
        folder: &str,
        generation: u64,
        step: StepDone,
        outcome: Result<StepOutcome, StorageError>,
    ) {
        let StepDone {
            path,
            planned_copy,
            content,
        } = step;
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        runtime.steps.remove(&path);
        if let Some(placed) = &content {
            self.content_step_finished(folder, placed.content);
        }
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        match outcome {
            Ok(outcome) => {
                if let Some(placed) = content {
                    let Placed {
                        content,
                        place,
                        record,
                    } = placed;
                    self.locator.insert(folder, content, place, record);
                }
                if let Some(copy) = outcome.conflict_copy {
                    info!(folder, %path, %copy, "kept the losing version as a conflict copy");
                    runtime.conflicts.push(copy.clone());
                    let scope = syncroh_core::planner::ScanScope::Paths(vec![copy]);
                    self.queue_scan(folder, scope, ScanOrigin::Required);
                } else if planned_copy && let Some(trashed) = outcome.trashed {
                    warn!(
                        folder,
                        %path,
                        %trashed,
                        "no conflict copy could be made; the losing version is in the trash"
                    );
                }
                self.feed(folder, Event::Applied { path }).await;
            }
            Err(error) if error.is_marker_missing() => {
                self.feed(folder, Event::MarkerMissing).await;
            }
            Err(error) => {
                debug!(folder, %path, %error, "step refused");
                self.feed(folder, Event::ApplyFailed { path }).await;
            }
        }
    }

    /// Passes another author's batch on to the connected members of its folder that may read
    /// it, except the peer it came from and its author (decision 51: any device may relay), so
    /// edits cross a partial mesh. The caller relays only a batch that was pushed (not one
    /// answering its own pull) and that the store had not held (`BatchOutcome::New`), so each
    /// device relays a batch at most once and relaying ends. A peer whose relay queue is full
    /// is skipped; the periodic pull brings it the batch, as it brings batches this device
    /// pulled.
    pub(super) fn relay(&mut self, batch: &SignedBatch, from: Fingerprint) {
        let members = self
            .peers
            .connected_members(&self.spec, &batch.folder, &self.me);
        for peer in members {
            if peer == from || peer == batch.author {
                continue;
            }
            let Some(session) = self.peers.session(&peer) else {
                continue;
            };
            match session.relay_batch(batch.clone()) {
                Ok(true) => {}
                Ok(false) => debug!(%peer, "batch not relayed: the peer's queue is busy"),
                Err(error) => debug!(%peer, %error, "batch not relayed"),
            }
        }
    }

    /// Queues a batch to every connected peer that shares its folder.
    fn broadcast(&mut self, batch: SignedBatch) {
        let members = self
            .peers
            .connected_members(&self.spec, &batch.folder, &self.me);
        for peer in members {
            let Some(session) = self.peers.session(&peer) else {
                continue;
            };
            if let Err(error) = session.send_batch(batch.clone()) {
                debug!(%peer, %error, "batch not queued");
            }
        }
    }
}
