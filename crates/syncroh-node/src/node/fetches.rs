// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fetching content for the event loop, and the fetched content's life in `.syncroh/tmp`.
//!
//! A new fetch first looks for the content on this device and copies it (`reuse.rs`); only
//! when no copy there holds it does it go to a connected peer that shares the folder. Either
//! way the content is verified and the temp file finished before `BlocksReady`. Each attempt
//! goes to the connected member asked longest ago (one never asked first) among those that
//! have not answered that they do not hold the content. A failed fetch is retried after a
//! pause that doubles from [`FETCH_RETRY`] up to [`MAX_FETCH_RETRY`]. Once every connected
//! member answered "not found", it waits for a new batch for its path or a member that has not
//! answered so. A member's first session starts the pause and the failure count over, unless
//! it answered "not found". After [`MAX_FETCH_ATTEMPTS`] failures in a row the fetch no longer
//! holds the folder busy. Once every other member of the folder answered "not found", the
//! fetch is given up and the planner gets `ApplyFailed` for its paths
//! ([`Engine::fail_unfetchable`]).
//!
//! One fetched content serves every replace step that puts it at some path: each step copies
//! it (`storage/steps.rs`). The content file is removed once the last step using it finished
//! and no fetch of it runs; a step that needs it again later fetches it again.

use std::time::Duration;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::SignedBatch;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{BlockRequest, Event};
use tracing::{debug, warn};

use super::folder::{Fetch, MAX_FETCH_ATTEMPTS};
use super::run::{Engine, Internal};
use crate::protocol::BlocksRefusal;
use crate::transfer::TransferError;
use crate::transport::blocking;

const FETCH_RETRY: Duration = Duration::from_secs(2);
const MAX_FETCH_RETRY: Duration = Duration::from_secs(60);

/// Why a fetch attempt failed.
pub(super) struct FetchFailure {
    pub(super) fetch: u64,
    pub(super) peer: Fingerprint,
    pub(super) error: String,
    pub(super) not_found: bool,
}

impl Engine {
    pub(super) fn fetch(&mut self, folder: &str, request: BlockRequest) {
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        self.locator.mark_fetching(folder, request.content);
        if let Some(fetch) = runtime.fetches.get_mut(&request.content) {
            if !fetch.paths.contains(&request.path) {
                fetch.paths.push(request.path);
            }
            self.pump_fetches(folder);
            return;
        }
        self.last_fetch += 1;
        let id = self.last_fetch;
        // Looking on this device first holds the fetch as running, so it neither goes to the
        // network nor fails for want of a member meanwhile.
        let local = self.stopping.is_none() && self.fill_locally(folder, &request, id);
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        runtime.fetches.insert(
            request.content,
            Fetch {
                id,
                paths: vec![request.path.clone()],
                request,
                running: local,
                task: None,
                failures: 0,
                attempts: 0,
                asked: Default::default(),
                retry_at: None,
                not_found: Default::default(),
            },
        );
        if !local {
            self.pump_fetches(folder);
        }
    }

    /// No copy of the content is on this device: the fetch goes to the network.
    pub(super) fn on_not_local(
        &mut self,
        folder: &str,
        generation: u64,
        content: [u8; 32],
        id: u64,
    ) {
        let Some(fetch) = self
            .folders
            .get_mut(folder)
            .filter(|runtime| runtime.generation == generation)
            .and_then(|runtime| runtime.fetches.get_mut(&content))
            .filter(|fetch| fetch.id == id)
        else {
            return;
        };
        fetch.running = false;
        self.pump_fetches(folder);
    }

    /// Gives up each fetch that every other member of the folder answered it does not hold
    /// (`Command::RequestBlocks`): the planner gets `ApplyFailed` for each path that asked
    /// for the content, and what was fetched of it is dropped. A folder with no other member
    /// has nobody to fetch from, so its fetches fail once no copy on this device held the
    /// content. While a member that has not answered so is unreachable, the fetch keeps
    /// waiting.
    pub(super) fn fail_unfetchable(&mut self, folder: &str) {
        let others: Vec<Fingerprint> = self
            .spec
            .folders
            .get(folder)
            .map(|entry| {
                entry
                    .members
                    .iter()
                    .filter(|member| **member != self.me)
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        let gone: Vec<[u8; 32]> = runtime
            .fetches
            .iter()
            .filter(|(_, fetch)| {
                !fetch.running && others.iter().all(|peer| fetch.not_found.contains(peer))
            })
            .map(|(content, _)| *content)
            .collect();
        for content in gone {
            let Some(fetch) = self
                .folders
                .get_mut(folder)
                .and_then(|runtime| runtime.fetches.remove(&content))
            else {
                continue;
            };
            warn!(
                folder,
                paths = ?fetch.paths,
                "no member holds the content any more; giving up its fetch"
            );
            self.locator.unmark_fetching(folder, &content);
            self.transport.cancel_fetch(folder, content);
            self.discard_unwanted(folder, content);
            for path in fetch.paths {
                self.pending
                    .push_back((folder.to_owned(), Event::ApplyFailed { path }));
            }
        }
    }

    /// Starts every waiting fetch whose pause is over on the connected member it asked longest
    /// ago, and schedules the next retry for the fetches still paused.
    pub(super) fn pump_fetches(&mut self, folder: &str) {
        if self.stopping.is_some() {
            return;
        }
        self.fail_unfetchable(folder);
        let members = self.peers.connected_members(&self.spec, folder, &self.me);
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        if members.is_empty() {
            return;
        }
        let generation = runtime.generation;
        let now = tokio::time::Instant::now();
        let mut next_retry: Option<tokio::time::Instant> = None;
        for (content, fetch) in &mut runtime.fetches {
            if fetch.running {
                continue;
            }
            if !fetch.has_candidate(&members) {
                continue;
            }
            if let Some(at) = fetch.retry_at.filter(|at| *at > now) {
                next_retry = Some(next_retry.map_or(at, |next| next.min(at)));
                continue;
            }
            let peer = members
                .iter()
                .filter(|peer| !fetch.not_found.contains(*peer))
                .min_by_key(|peer| fetch.asked.get(*peer).copied())
                .copied();
            let Some(peer) = peer else {
                continue;
            };
            let Some(session) = self.peers.session(&peer) else {
                continue;
            };
            fetch.running = true;
            fetch.attempts += 1;
            fetch.asked.insert(peer, fetch.attempts);
            let (request, internal, folder, content, id) = (
                fetch.request.clone(),
                self.internal.clone(),
                folder.to_owned(),
                *content,
                fetch.id,
            );
            let task = tokio::spawn(async move {
                let message = match session.request_blocks(&folder, &request).await {
                    Ok(_) => Internal::Fetched {
                        folder,
                        generation,
                        content,
                        fetch: id,
                    },
                    Err(error) => Internal::FetchFailed {
                        folder,
                        generation,
                        content,
                        fetch: id,
                        peer,
                        not_found: matches!(error, TransferError::Refused(BlocksRefusal::NotFound)),
                        error: crate::text::error_chain(&error),
                    },
                };
                let _ = internal.send(message);
            });
            fetch.task = Some(task.abort_handle());
        }
        if let Some(at) = next_retry {
            self.schedule_fetch_retry(at);
        }
    }

    /// Sends `RetryFetches` at `at`, unless one is due by then already.
    fn schedule_fetch_retry(&mut self, at: tokio::time::Instant) {
        if self.fetch_retry_at.is_some_and(|due| due <= at) {
            return;
        }
        self.fetch_retry_at = Some(at);
        let internal = self.internal.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(at).await;
            let _ = internal.send(Internal::RetryFetches);
        });
    }

    pub(super) fn on_fetch_failed(
        &mut self,
        folder: &str,
        generation: u64,
        content: [u8; 32],
        failure: FetchFailure,
    ) {
        let FetchFailure {
            fetch: id,
            peer,
            error,
            not_found,
        } = failure;
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        let Some(fetch) = runtime
            .fetches
            .get_mut(&content)
            .filter(|fetch| fetch.id == id)
        else {
            return;
        };
        fetch.running = false;
        fetch.task = None;
        fetch.failures = fetch.failures.saturating_add(1);
        if not_found {
            fetch.not_found.insert(peer);
        }
        let pause = FETCH_RETRY
            .saturating_mul(1 << (fetch.failures - 1).min(16))
            .min(MAX_FETCH_RETRY);
        let at = tokio::time::Instant::now() + pause;
        fetch.retry_at = Some(at);
        let path = &fetch.request.path;
        match fetch.failures {
            1 => warn!(folder, %path, %peer, error, ?pause, "fetch failed; will retry"),
            MAX_FETCH_ATTEMPTS => warn!(
                folder,
                %path,
                %peer,
                error,
                "fetch keeps failing; it no longer holds the folder busy but keeps retrying \
                 while a connected peer may hold the content"
            ),
            _ => debug!(folder, %path, %peer, error, ?pause, "fetch failed again; will retry"),
        }
        self.schedule_fetch_retry(at);
        self.fail_unfetchable(folder);
    }

    /// A batch for these paths may name content another member now holds: fetches of those
    /// paths ask again, from every peer, at once.
    pub(super) fn batch_arrived(&mut self, batch: &SignedBatch) {
        let Some(runtime) = self.folders.get_mut(&batch.folder) else {
            return;
        };
        let paths: std::collections::BTreeSet<&NfcPath> =
            batch.records.iter().map(|record| &record.path).collect();
        let mut renewed = false;
        for fetch in runtime.fetches.values_mut() {
            let named = fetch.paths.iter().any(|path| paths.contains(path));
            if named && !fetch.not_found.is_empty() {
                fetch.not_found.clear();
                fetch.failures = 0;
                fetch.retry_at = None;
                renewed = true;
            }
        }
        if renewed {
            self.pump_fetches(&batch.folder);
        }
    }

    /// A fetch finished. Only the current fetch of the content (not one cancelled since, even
    /// if requested again) answers the planner's request with `BlocksReady`; content nobody
    /// wants any more is removed.
    pub(super) async fn on_fetched(
        &mut self,
        folder: &str,
        generation: u64,
        content: [u8; 32],
        id: u64,
    ) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        if runtime.finish_fetch(&content, id) {
            self.feed(folder, Event::BlocksReady { content }).await;
        } else {
            self.discard_unwanted(folder, content);
        }
    }

    /// `Command::CancelFetch`: no step wants `content` any more. Stops its fetch, unmarks it
    /// as being fetched, and drops what was fetched of it: the transfer's progress, its part
    /// file and a finished content file no step uses.
    pub(super) fn cancel_fetch(&mut self, folder: &str, content: [u8; 32]) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if let Some(task) = runtime
            .fetches
            .remove(&content)
            .and_then(|fetch| fetch.task)
        {
            task.abort();
        }
        self.locator.unmark_fetching(folder, &content);
        self.transport.cancel_fetch(folder, content);
        self.discard_unwanted(folder, content);
    }

    /// Removes the content file of `content` when no fetch of it runs and no step uses it.
    fn discard_unwanted(&mut self, folder: &str, content: [u8; 32]) {
        let Some(runtime) = self.folders.get(folder) else {
            return;
        };
        if runtime.fetches.contains_key(&content) || runtime.content_steps.contains_key(&content) {
            return;
        }
        let Some(handle) = runtime.handle.clone() else {
            return;
        };
        let folder = folder.to_owned();
        tokio::spawn(async move {
            if let Err(error) = blocking(move || handle.discard_content(&content)).await {
                debug!(
                    folder,
                    %error,
                    "removing fetched content failed; clean_temp removes it later"
                );
            }
        });
    }

    /// A replace step that wrote `content` finished. Once no step uses it and no fetch of it
    /// runs, the content file is removed.
    pub(super) fn content_step_finished(&mut self, folder: &str, content: [u8; 32]) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        let Some(count) = runtime.content_steps.get_mut(&content) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            runtime.content_steps.remove(&content);
            self.discard_unwanted(folder, content);
        }
    }
}
