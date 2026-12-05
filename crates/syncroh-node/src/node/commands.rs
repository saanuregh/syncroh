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
//! copy storage made under a fresh name is scanned so it gets published. Fetches go to a
//! connected peer that shares the folder; the transport verifies the content and finishes the
//! temp file, then reports `BlocksReady`. A failed fetch is retried on another peer after a
//! pause, up to [`MAX_FETCH_ATTEMPTS`] times, and again whenever a peer connects.

use std::time::Duration;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::SignedBatch;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{
    BlockRequest, Command, Event, MetadataPlan, OldFile, ReplacePlan, StatusEvent, TrashPlan,
};
use tracing::{debug, error, info, warn};

use super::folder::{Fetch, MAX_FETCH_ATTEMPTS};
use super::run::{Engine, Internal};
use super::scans::ScanOrigin;
use crate::storage::{StepOutcome, StorageError};
use crate::transport::blocking;

const FETCH_RETRY: Duration = Duration::from_secs(2);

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

    fn planned_copy(&self) -> bool {
        match self {
            Step::Replace(plan) => matches!(plan.old, OldFile::ConflictCopy(_)),
            Step::Trash(plan) => matches!(plan.old, OldFile::ConflictCopy(_)),
            Step::Metadata(_) => false,
        }
    }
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
        for command in commands {
            match command {
                Command::RequestBlocks(request) => self.fetch(folder, request),
                Command::Replace(plan) => self.step(folder, Step::Replace(plan)),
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
    /// store has one epoch per device and a saved state on any other epoch counts as stale.
    async fn raise_epoch(&mut self, folder: &str, seen: u64, epoch: u64) -> Result<(), String> {
        let store = self.store.clone();
        let stored = blocking(move || store.bump_epoch_past(seen))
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
        self.locator.set(folder, planner.content_paths());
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
        let planned_copy = step.planned_copy();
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
                outcome,
            });
        });
    }

    pub(super) async fn on_stepped(
        &mut self,
        folder: &str,
        generation: u64,
        path: NfcPath,
        planned_copy: bool,
        outcome: Result<StepOutcome, StorageError>,
    ) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        runtime.steps.remove(&path);
        match outcome {
            Ok(outcome) => {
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

    fn fetch(&mut self, folder: &str, request: BlockRequest) {
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        runtime.fetches.entry(request.content).or_insert(Fetch {
            request,
            running: false,
            failures: 0,
            tried: Default::default(),
        });
        self.pump_fetches(folder);
    }

    /// Starts every waiting fetch that has a connected peer to fetch from, preferring peers it
    /// has not failed with.
    pub(super) fn pump_fetches(&mut self, folder: &str) {
        if self.stopping.is_some() {
            return;
        }
        let members = self.peers.connected_members(&self.spec, folder, &self.me);
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        if members.is_empty() {
            return;
        }
        let generation = runtime.generation;
        for (content, fetch) in &mut runtime.fetches {
            if fetch.running || fetch.failures >= MAX_FETCH_ATTEMPTS {
                continue;
            }
            let peer = members
                .iter()
                .find(|peer| !fetch.tried.contains(*peer))
                .or_else(|| members.first())
                .copied();
            let Some(peer) = peer else {
                continue;
            };
            let Some(session) = self.peers.session(&peer) else {
                continue;
            };
            fetch.running = true;
            let (request, internal, folder, content) = (
                fetch.request.clone(),
                self.internal.clone(),
                folder.to_owned(),
                *content,
            );
            tokio::spawn(async move {
                if let Err(error) = session.request_blocks(&folder, &request).await {
                    let _ = internal.send(Internal::FetchFailed {
                        folder,
                        generation,
                        content,
                        peer,
                        error: error.to_string(),
                    });
                }
            });
        }
    }

    pub(super) fn on_fetch_failed(
        &mut self,
        folder: &str,
        generation: u64,
        content: [u8; 32],
        peer: Fingerprint,
        error: &str,
    ) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        let Some(fetch) = runtime.fetches.get_mut(&content) else {
            return;
        };
        fetch.running = false;
        fetch.failures += 1;
        fetch.tried.insert(peer);
        warn!(folder, path = %fetch.request.path, %peer, error, "fetch failed");
        if fetch.failures >= MAX_FETCH_ATTEMPTS {
            let path = fetch.request.path.clone();
            warn!(folder, %path, "fetch gave up until a peer connects again");
        }
        if !self.fetch_retry_scheduled {
            self.fetch_retry_scheduled = true;
            let internal = self.internal.clone();
            tokio::spawn(async move {
                tokio::time::sleep(FETCH_RETRY).await;
                let _ = internal.send(Internal::RetryFetches);
            });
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
