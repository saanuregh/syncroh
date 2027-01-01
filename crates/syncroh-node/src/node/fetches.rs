// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fetching content for the event loop, and the fetched content's life in `.syncroh/tmp`.
//!
//! A new fetch first looks for the content on this device and copies it (`reuse.rs`); only when
//! no copy there holds it does it go to a connected peer that shares the folder. Either way the
//! content is verified and the temp file finished before `BlocksReady`. Each attempt takes
//! pieces from as many connected members as the file has pieces, at most
//! [`MAX_PEERS_PER_FETCH`](crate::transfer::MAX_PEERS_PER_FETCH) (`transfer/pieces.rs`), among
//! those that have not answered that they do not hold the content: members never asked first,
//! then those asked longest ago, taking turns among equals so that new fetches spread across the
//! members. Fetches start in an order of this device's own, so that devices missing the same
//! files begin with different ones and then get the rest from each other. Every candidate is
//! handed to the attempt; those past the limit wait there and take the place of a member that
//! leaves, as does a member that connects while it runs. Members still fetching the content
//! themselves give what they have, beside those. An attempt fails once every member in it left and
//! waiting for the ones still fetching brings no more, or when it waits for a member to say what
//! changed (`transfer.rs`). A member that answered "not found" stays out of later attempts until
//! it says that it holds a part. A failed fetch is retried after a pause that doubles from
//! [`FETCH_RETRY`] up to [`MAX_FETCH_RETRY`]. Once every connected member answered "not found", it
//! waits for a new batch for its path or a member that has not answered so. A member's first
//! session starts the pause and the failure count over, unless it answered "not found". After
//! [`MAX_FETCH_ATTEMPTS`] failures in a row the fetch no longer holds the folder busy. Once every
//! other member of the folder answered "not found", the fetch is given up and the planner gets
//! `ApplyFailed` for its paths ([`Engine::fail_unfetchable`]).
//!
//! One fetched content serves every replace step that puts it at some path: each step copies
//! it (`storage/steps.rs`). The content file is removed once the last step using it finished
//! and no fetch of it runs; a step that needs it again later fetches it again.

use std::hash::BuildHasher;
use std::sync::Arc;
use std::time::Duration;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::SignedBatch;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{BlockRequest, Event};
use tracing::{debug, warn};

use super::folder::{Fetch, MAX_FETCH_ATTEMPTS};
use super::run::{Engine, Internal};
use crate::transport::{Session, blocking};

const FETCH_RETRY: Duration = Duration::from_secs(2);
const MAX_FETCH_RETRY: Duration = Duration::from_secs(60);

/// Why a fetch attempt failed.
pub(super) struct FetchFailure {
    pub(super) fetch: u64,
    /// The member that left the attempt last or that it waits for, if any took part.
    pub(super) peer: Option<Fingerprint>,
    pub(super) error: String,
    /// The members that answered they do not hold the content.
    pub(super) not_found: Vec<Fingerprint>,
}

impl Engine {
    /// `Command::RequestBlocks`. Returns the content if its fetch is new: the caller starts
    /// it with [`Engine::start_fetches`] once it handed over every request it has.
    pub(super) fn fetch(&mut self, folder: &str, request: BlockRequest) -> Option<[u8; 32]> {
        let runtime = self.folders.get_mut(folder).filter(|r| r.takes_work())?;
        self.locator.mark_fetching(folder, request.content);
        if let Some(fetch) = runtime.fetches.get_mut(&request.content) {
            if !fetch.paths.contains(&request.path) {
                fetch.paths.push(request.path);
            }
            return None;
        }
        self.last_fetch += 1;
        let content = request.content;
        runtime.fetches.insert(
            content,
            Fetch {
                id: self.last_fetch,
                paths: vec![request.path.clone()],
                request,
                running: false,
                task: None,
                joining: None,
                working: Default::default(),
                failures: 0,
                attempts: 0,
                asked: Default::default(),
                retry_at: None,
                not_found: Default::default(),
                heard: Default::default(),
            },
        );
        Some(content)
    }

    /// Starts the fetches of `contents`, just handed over by [`Engine::fetch`]: each first
    /// looks for its content on this device, which holds it as running, so it neither goes to
    /// the network nor fails for want of a member meanwhile.
    pub(super) fn start_fetches(&mut self, folder: &str, mut contents: Vec<[u8; 32]>) {
        contents.sort_by_cached_key(|content| self.fetch_order.hash_one(content));
        for content in contents {
            let Some((request, id)) = self
                .folders
                .get(folder)
                .and_then(|runtime| runtime.fetches.get(&content))
                .filter(|fetch| !fetch.running)
                .map(|fetch| (fetch.request.clone(), fetch.id))
            else {
                continue;
            };
            let local = self.stopping.is_none() && self.fill_locally(folder, &request, id);
            if let Some(fetch) = self
                .folders
                .get_mut(folder)
                .and_then(|runtime| runtime.fetches.get_mut(&content))
            {
                fetch.running = local;
            }
        }
        self.pump_fetches(folder);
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
                if let Some(runtime) = self.folders.get_mut(folder) {
                    let error = "no device holds its content any more".to_owned();
                    runtime.step_errors.insert(path.clone(), error);
                }
                self.pending
                    .push_back((folder.to_owned(), Event::ApplyFailed { path }));
            }
        }
    }

    /// Starts every waiting fetch whose pause is over on the connected members it may use, hands
    /// each running attempt the members that connected since, and schedules the next retry for
    /// the fetches still paused.
    pub(super) fn pump_fetches(&mut self, folder: &str) {
        if self.stopping.is_some() {
            return;
        }
        self.fail_unfetchable(folder);
        let members = self.peers.connected_members(&self.spec, folder, &self.me);
        let sessions: Vec<(Fingerprint, Arc<Session>)> = members
            .iter()
            .filter_map(|peer| Some((*peer, self.peers.session(peer)?)))
            .collect();
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        if sessions.is_empty() {
            return;
        }
        let generation = runtime.generation;
        let now = tokio::time::Instant::now();
        let mut next_retry: Option<tokio::time::Instant> = None;
        let mut waiting = Vec::new();
        for (content, fetch) in &mut runtime.fetches {
            if fetch.running {
                fetch.add_peers(&sessions, self.fetch_turn);
            } else {
                waiting.push((self.fetch_order.hash_one(content), *content));
            }
        }
        waiting.sort_unstable();
        for (_, content) in waiting {
            let Some(fetch) = runtime.fetches.get_mut(&content) else {
                continue;
            };
            if !fetch.has_candidate(&members) {
                continue;
            }
            if let Some(at) = fetch.retry_at.filter(|at| *at > now) {
                next_retry = Some(next_retry.map_or(at, |next| next.min(at)));
                continue;
            }
            let chosen = fetch.candidates(&sessions, self.fetch_turn);
            let Some((_, first)) = chosen.first().cloned() else {
                continue;
            };
            self.fetch_turn = self.fetch_turn.wrapping_add(1);
            let (joining, sources) = tokio::sync::mpsc::unbounded_channel();
            fetch.running = true;
            fetch.attempts += 1;
            fetch.joining = Some(joining);
            fetch.working.clear();
            fetch.heard.clear();
            for (peer, session) in &chosen {
                fetch.hand(*peer, session);
            }
            let (request, internal, folder, content, id) = (
                fetch.request.clone(),
                self.internal.clone(),
                folder.to_owned(),
                content,
                fetch.id,
            );
            let task = tokio::spawn(async move {
                let message = match first.request_pieces(&folder, &request, sources).await {
                    Ok(_) => Internal::Fetched {
                        folder,
                        generation,
                        content,
                        fetch: id,
                    },
                    Err(failed) => Internal::FetchFailed {
                        folder,
                        generation,
                        content,
                        fetch: id,
                        peer: failed.peer,
                        not_found: failed.not_found,
                        error: crate::text::error_chain(&failed.error),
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
        fetch.joining = None;
        fetch.working.clear();
        fetch.failures = fetch.failures.saturating_add(1);
        // One that began to fetch the content after it answered is asked again.
        let lacking = not_found
            .into_iter()
            .filter(|peer| !fetch.heard.contains(peer));
        fetch.not_found.extend(lacking);
        let pause = FETCH_RETRY
            .saturating_mul(1 << (fetch.failures - 1).min(16))
            .min(MAX_FETCH_RETRY);
        let at = tokio::time::Instant::now() + pause;
        fetch.retry_at = Some(at);
        let path = &fetch.request.path;
        match fetch.failures {
            1 => warn!(folder, %path, ?peer, error, ?pause, "fetch failed; will retry"),
            MAX_FETCH_ATTEMPTS => warn!(
                folder,
                %path,
                ?peer,
                error,
                "fetch keeps failing; it no longer holds the folder busy but keeps retrying \
                 while a connected peer may hold the content"
            ),
            _ => debug!(folder, %path, ?peer, error, ?pause, "fetch failed again; will retry"),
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

    /// `peer` says it holds a part of content fetched here, though it may have answered before
    /// that it does not know it: the fetch may ask it again, after its pause if it is in one.
    pub(super) fn peer_holds(&mut self, peer: Fingerprint, folder: &str, content: &[u8; 32]) {
        let Some(fetch) = self
            .folders
            .get_mut(folder)
            .and_then(|runtime| runtime.fetches.get_mut(content))
        else {
            return;
        };
        fetch.heard.insert(peer);
        if fetch.not_found.remove(&peer) {
            self.pump_fetches(folder);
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
        self.transport.release_fetched(folder, content);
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

impl Fetch {
    /// The connected members this fetch may still ask, in the order to ask them: never asked
    /// first, then asked longest ago; equals take turns by `turn`.
    fn candidates(
        &self,
        sessions: &[(Fingerprint, Arc<Session>)],
        turn: usize,
    ) -> Vec<(Fingerprint, Arc<Session>)> {
        let mut candidates: Vec<(Fingerprint, Arc<Session>)> = sessions
            .iter()
            .filter(|(peer, _)| !self.not_found.contains(peer))
            .cloned()
            .collect();
        if !candidates.is_empty() {
            let start = turn % candidates.len();
            candidates.rotate_left(start);
        }
        candidates.sort_by_key(|(peer, _)| self.asked.get(peer).copied());
        candidates
    }

    /// Hands the running attempt the sessions it was not given yet, of members it may still
    /// ask; a member's new session replaces one it was given before.
    fn add_peers(&mut self, sessions: &[(Fingerprint, Arc<Session>)], turn: usize) {
        if self.joining.is_none() {
            return;
        }
        for (peer, session) in self.candidates(sessions, turn) {
            if self.working.get(&peer) == Some(&session.piece_source().link) {
                continue;
            }
            if !self.hand(peer, &session) {
                return;
            }
        }
    }

    /// Gives the running attempt `session`; false once the attempt has ended.
    fn hand(&mut self, peer: Fingerprint, session: &Session) -> bool {
        let Some(joining) = &self.joining else {
            return false;
        };
        let source = session.piece_source();
        let link = source.link;
        if joining.send(source).is_err() {
            return false;
        }
        self.working.insert(peer, link);
        self.asked.insert(peer, self.attempts);
        true
    }
}
