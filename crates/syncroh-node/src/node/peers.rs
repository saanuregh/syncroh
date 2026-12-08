// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sessions with peers, dialing, and batch requests.
//!
//! The node dials every device that shares a configured folder with it and accepts the rest.
//! A peer may briefly have two sessions (both sides dialed); the transport keeps one and
//! closes the other, so the node keeps every handle it got, watches each for closing, and uses
//! the newest open one. A peer counts as gone when its last handle closes; it is dialed again
//! with a growing pause. A handle closed because another session took its place (on either
//! side) starts a handover instead: the replacing session may reach the node after the old one
//! closed, so for [`HANDOVER_GRACE`] the peer keeps its queued requests and pull rounds, is not
//! dialed, and is not reported gone. A session arriving in that time continues as a later
//! link; otherwise the peer is gone then.
//!
//! A session answers one batch request at a time, so requests to a peer are queued per peer
//! and the next goes out when `BatchesDone` arrives. Each request is built when it is sent,
//! from `Planner::batch_request`, rather than taken from the `Command::RequestBatches` that
//! asked for it: both come from the same per-author, per-epoch progress, which only grows
//! between the two (a reset clears it, but a reset also issues a new `RequestBatches`), so the
//! request built later asks for the same batches minus those that arrived meanwhile.
//!
//! A folder's pull round waits for every peer it asked; then the planner gets `PullDone` with
//! the number that answered without a denial. A peer asked again while its answer for the
//! folder is in flight is marked: after that `BatchesDone` it gets one more request, and the
//! round waits for the second answer, since the first one began before the new ask.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::planner::Event;
use syncroh_core::spec::EffectiveSpec;
use tracing::debug;

use super::folder::PullRound;
use super::run::{Engine, Internal};
use crate::transport::{Session, SessionError};

const FIRST_REDIAL: Duration = Duration::from_secs(1);
const MAX_REDIAL: Duration = Duration::from_secs(60);
/// How long a peer whose session was replaced waits for the replacing one; within setup's
/// own deadline, since the replacing session is past setup or close to it.
const HANDOVER_GRACE: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct Peers {
    peers: BTreeMap<Fingerprint, PeerState>,
    pub(super) dialing: BTreeSet<Fingerprint>,
    next_link: u64,
    next_handover: u64,
}

struct PeerState {
    /// Open handles, oldest first, with the node's own link number.
    links: Vec<(u64, Arc<Session>)>,
    /// The folder whose batch request is being answered, and the link it went out on.
    in_flight: Option<(String, u64)>,
    queue: VecDeque<String>,
    redial_after: Duration,
    /// Set while the last link was replaced and the replacing session is awaited.
    handover: Option<u64>,
}

impl Default for PeerState {
    fn default() -> PeerState {
        PeerState {
            links: Vec::new(),
            in_flight: None,
            queue: VecDeque::new(),
            redial_after: FIRST_REDIAL,
            handover: None,
        }
    }
}

impl PeerState {
    /// Connected, or handing over to a replacing session.
    fn reachable(&self) -> bool {
        !self.links.is_empty() || self.handover.is_some()
    }
}

impl Peers {
    pub(super) fn session(&self, peer: &Fingerprint) -> Option<Arc<Session>> {
        let (_, session) = self.peers.get(peer)?.links.last()?;
        Some(session.clone())
    }

    pub(super) fn connected(&self) -> impl Iterator<Item = Fingerprint> + '_ {
        self.peers
            .iter()
            .filter(|(_, state)| !state.links.is_empty())
            .map(|(peer, _)| *peer)
    }

    /// Connected peers that are members of `folder` in `spec`.
    pub(super) fn connected_members(
        &self,
        spec: &EffectiveSpec,
        folder: &str,
        me: &Fingerprint,
    ) -> Vec<Fingerprint> {
        let Some(members) = spec.folders.get(folder).map(|entry| &entry.members) else {
            return Vec::new();
        };
        self.connected()
            .filter(|peer| peer != me && members.contains(peer))
            .collect()
    }

    /// Members of `folder` that are connected or handing over to a new session: the peers a
    /// waiting fetch may still get its content from, for whether it keeps the folder busy.
    pub(super) fn reachable_members(
        &self,
        spec: &EffectiveSpec,
        folder: &str,
        me: &Fingerprint,
    ) -> Vec<Fingerprint> {
        let Some(members) = spec.folders.get(folder).map(|entry| &entry.members) else {
            return Vec::new();
        };
        self.peers
            .iter()
            .filter(|(peer, state)| *peer != me && state.reachable() && members.contains(peer))
            .map(|(peer, _)| *peer)
            .collect()
    }

    pub(super) fn forget_folder(&mut self, folder: &str) {
        for state in self.peers.values_mut() {
            state.queue.retain(|queued| queued != folder);
        }
    }
}

impl Engine {
    /// Devices that share a configured folder with this one.
    fn wanted_peers(&self) -> BTreeSet<Fingerprint> {
        self.folders
            .keys()
            .filter_map(|id| self.spec.folders.get(id))
            .flat_map(|folder| folder.members.iter().copied())
            .filter(|peer| *peer != self.me && self.spec.devices.contains_key(peer))
            .collect()
    }

    /// Dials every wanted peer without a session or a dial in flight.
    pub(super) fn dial_missing(&mut self) {
        if self.stopping.is_some() {
            return;
        }
        for peer in self.wanted_peers() {
            let reachable = self
                .peers
                .peers
                .get(&peer)
                .is_some_and(PeerState::reachable);
            if reachable || !self.peers.dialing.insert(peer) {
                continue;
            }
            let (transport, internal) = (self.transport.clone(), self.internal.clone());
            tokio::spawn(async move {
                let outcome = transport.connect(&peer).await;
                let _ = internal.send(Internal::Dialed { peer, outcome });
            });
        }
    }

    pub(super) fn on_dialed(&mut self, peer: Fingerprint, outcome: Result<Session, SessionError>) {
        self.peers.dialing.remove(&peer);
        match outcome {
            Ok(session) => self.on_session(session),
            Err(error) => {
                debug!(%peer, %error, "dial failed");
                self.schedule_redial(peer);
            }
        }
    }

    pub(super) fn redial(&mut self, peer: Fingerprint) {
        let reachable = self
            .peers
            .peers
            .get(&peer)
            .is_some_and(PeerState::reachable);
        if !reachable {
            self.dial_missing();
        }
    }

    fn schedule_redial(&mut self, peer: Fingerprint) {
        if self.stopping.is_some() || !self.wanted_peers().contains(&peer) {
            return;
        }
        let state = self.peers.peers.entry(peer).or_default();
        let after = state.redial_after;
        state.redial_after = (after * 2).min(MAX_REDIAL);
        let internal = self.internal.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let _ = internal.send(Internal::Redial(peer));
        });
    }

    /// A session from a dial or an accept.
    pub(super) fn on_session(&mut self, session: Session) {
        if self.stopping.is_some() {
            return;
        }
        let peer = session.peer();
        if session.is_closed() {
            // Closed before it got here: a replaced one's successor comes on its own; for any
            // other, the peer is dialed again unless another session is up.
            debug!(%peer, "ignoring a session that closed before it was used");
            let reachable = self
                .peers
                .peers
                .get(&peer)
                .is_some_and(PeerState::reachable);
            if !reachable && !session.replaced() {
                self.schedule_redial(peer);
            }
            return;
        }
        let session = Arc::new(session);
        self.peers.next_link += 1;
        let link = self.peers.next_link;
        let state = self.peers.peers.entry(peer).or_default();
        let first = !state.reachable();
        state.handover = None;
        state.links.push((link, session.clone()));
        state.redial_after = FIRST_REDIAL;
        let internal = self.internal.clone();
        tokio::spawn(async move {
            session.closed().await;
            let replaced = session.replaced();
            let _ = internal.send(Internal::LinkClosed {
                peer,
                link,
                replaced,
            });
        });
        if first {
            self.events.peers();
            self.start_pulls_from(peer);
            self.retry_fetches_with(peer);
        } else {
            self.pump_requests(peer);
            for folder in self.folders_shared_with(&peer) {
                self.pump_fetches(&folder);
            }
        }
    }

    /// Folders this device runs that `peer` is a member of.
    fn folders_shared_with(&self, peer: &Fingerprint) -> Vec<String> {
        self.folders
            .keys()
            .filter(|id| {
                self.spec
                    .folders
                    .get(*id)
                    .is_some_and(|folder| folder.members.contains(peer))
            })
            .cloned()
            .collect()
    }

    /// Asks a newly connected peer for every shared folder's batches.
    fn start_pulls_from(&mut self, peer: Fingerprint) {
        for folder in self.folders_shared_with(&peer) {
            self.start_pull(&folder, Some(peer));
        }
    }

    /// A peer's first session is a new chance for each waiting fetch it has not answered "not
    /// found": their failure counts and pauses start over, and they may try it at once. Later
    /// links (a replaced session, both sides dialing) reset nothing, so a flapping link does
    /// not keep `sync_once` waiting.
    fn retry_fetches_with(&mut self, peer: Fingerprint) {
        for folder in self.folders_shared_with(&peer) {
            if let Some(runtime) = self.folders.get_mut(&folder) {
                for fetch in runtime.fetches.values_mut() {
                    if !fetch.not_found.contains(&peer) {
                        fetch.failures = 0;
                        fetch.retry_at = None;
                    }
                }
            }
            self.pump_fetches(&folder);
        }
    }

    pub(super) fn on_link_closed(&mut self, peer: Fingerprint, link: u64, replaced: bool) {
        let Some(state) = self.peers.peers.get_mut(&peer) else {
            return;
        };
        let known = state.links.len();
        state.links.retain(|(id, _)| *id != link);
        if state.links.len() == known {
            return;
        }
        let lost_request = state
            .in_flight
            .take_if(|(_, on_link)| *on_link == link)
            .map(|(folder, _)| folder);
        if !state.links.is_empty() || replaced {
            if let Some(folder) = lost_request {
                state.queue.push_front(folder);
            }
            if state.links.is_empty() {
                self.peers.next_handover += 1;
                let token = self.peers.next_handover;
                let state = self.peers.peers.entry(peer).or_default();
                state.handover = Some(token);
                debug!(%peer, "session replaced; waiting for the one that replaced it");
                let internal = self.internal.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(HANDOVER_GRACE).await;
                    let _ = internal.send(Internal::HandoverExpired { peer, token });
                });
                return;
            }
            self.pump_requests(peer);
            return;
        }
        self.peer_gone(peer, lost_request);
    }

    /// No session replaced the one that closed in time: the peer is gone.
    pub(super) fn on_handover_expired(&mut self, peer: Fingerprint, token: u64) {
        let Some(state) = self.peers.peers.get_mut(&peer) else {
            return;
        };
        if state.handover != Some(token) || !state.links.is_empty() {
            return;
        }
        state.handover = None;
        debug!(%peer, "no session replaced the closed one");
        self.peer_gone(peer, None);
    }

    fn peer_gone(&mut self, peer: Fingerprint, lost_request: Option<String>) {
        let Some(state) = self.peers.peers.get_mut(&peer) else {
            return;
        };
        debug!(%peer, "peer gone");
        self.events.peers();
        let mut abandoned: Vec<String> = state.queue.drain(..).collect();
        abandoned.extend(lost_request);
        state.in_flight = None;
        for folder in abandoned {
            self.peer_left_round(&folder, peer);
        }
        let rounds: Vec<String> = self
            .folders
            .iter()
            .filter(|(_, runtime)| {
                runtime
                    .round
                    .as_ref()
                    .is_some_and(|round| round.waiting.contains(&peer))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for folder in rounds {
            self.peer_left_round(&folder, peer);
        }
        self.schedule_redial(peer);
    }

    /// Every folder asks every connected member for batches (the periodic pull).
    pub(super) fn pull_all(&mut self) {
        let folders: Vec<String> = self.folders.keys().cloned().collect();
        for folder in folders {
            self.start_pull(&folder, None);
        }
    }

    /// Asks connected members of `folder` (or only `only`) for batches, as one round.
    pub(super) fn start_pull(&mut self, folder: &str, only: Option<Fingerprint>) {
        if self.stopping.is_some() {
            return;
        }
        let targets: Vec<Fingerprint> = self
            .peers
            .connected_members(&self.spec, folder, &self.me)
            .into_iter()
            .filter(|peer| only.is_none_or(|only| only == *peer))
            .collect();
        let Some(runtime) = self.folders.get_mut(folder).filter(|r| r.takes_work()) else {
            return;
        };
        if runtime.round.is_none() {
            runtime.rounds_started += 1;
            runtime.round = Some(PullRound {
                id: runtime.rounds_started,
                waiting: BTreeSet::new(),
                again: BTreeSet::new(),
                answered: 0,
            });
        }
        let round = runtime.round.as_mut().expect("set above");
        let mut queue = Vec::new();
        for peer in targets {
            let state = self.peers.peers.entry(peer).or_default();
            let in_flight = state
                .in_flight
                .as_ref()
                .is_some_and(|(asked, _)| asked == folder);
            let queued = state.queue.iter().any(|queued| queued == folder);
            round.waiting.insert(peer);
            if in_flight {
                // Its answer began before this ask: ask once more after it.
                round.again.insert(peer);
            } else if !queued {
                queue.push(peer);
            }
        }
        if round.waiting.is_empty() {
            self.finish_round(folder);
            return;
        }
        for peer in queue {
            let state = self.peers.peers.entry(peer).or_default();
            state.queue.push_back(folder.to_owned());
            self.pump_requests(peer);
        }
    }

    /// Sends the peer's next queued request when none is being answered.
    fn pump_requests(&mut self, peer: Fingerprint) {
        loop {
            let Some(state) = self.peers.peers.get_mut(&peer) else {
                return;
            };
            if state.in_flight.is_some() {
                return;
            }
            let Some((link, session)) = state.links.last().cloned() else {
                return;
            };
            let Some(folder) = state.queue.pop_front() else {
                return;
            };
            let request = self
                .folders
                .get(&folder)
                .and_then(|runtime| runtime.planner.as_ref())
                .map(|planner| planner.batch_request());
            let Some(request) = request else {
                continue;
            };
            let state = self.peers.peers.get_mut(&peer).expect("checked above");
            match session.request_batches(&request) {
                Ok(()) => {
                    state.in_flight = Some((folder, link));
                    return;
                }
                Err(SessionError::RequestPending) => {
                    state.queue.push_front(folder);
                    return;
                }
                Err(error) => {
                    // The link is closing: drop it now, which sends the request on another
                    // link or starts a handover; its watcher then finds it gone.
                    debug!(%peer, %error, "batch request not sent");
                    state.queue.push_front(folder);
                    self.on_link_closed(peer, link, session.replaced());
                    return;
                }
            }
        }
    }

    pub(super) fn on_batches_done(&mut self, peer: Fingerprint, folder: &str, denied: bool) {
        if let Some(state) = self.peers.peers.get_mut(&peer)
            && state
                .in_flight
                .as_ref()
                .is_some_and(|(asked, _)| asked == folder)
        {
            state.in_flight = None;
        }
        if denied {
            debug!(%peer, folder, "peer denied a batch request");
        }
        if let Some(round) = self
            .folders
            .get_mut(folder)
            .and_then(|runtime| runtime.round.as_mut())
            && round.waiting.contains(&peer)
        {
            if round.again.remove(&peer) {
                let state = self.peers.peers.entry(peer).or_default();
                if !state.queue.iter().any(|queued| queued == folder) {
                    state.queue.push_back(folder.to_owned());
                }
            } else {
                round.waiting.remove(&peer);
                round.answered += usize::from(!denied);
                if round.waiting.is_empty() {
                    self.finish_round(folder);
                }
            }
        }
        self.pump_requests(peer);
    }

    fn peer_left_round(&mut self, folder: &str, peer: Fingerprint) {
        if let Some(round) = self
            .folders
            .get_mut(folder)
            .and_then(|runtime| runtime.round.as_mut())
        {
            round.again.remove(&peer);
            if round.waiting.remove(&peer) && round.waiting.is_empty() {
                self.finish_round(folder);
            }
        }
    }

    fn finish_round(&mut self, folder: &str) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        let Some(round) = runtime.round.take() else {
            return;
        };
        runtime.rounds_finished = round.id;
        self.pending.push_back((
            folder.to_owned(),
            Event::PullDone {
                answered: round.answered,
            },
        ));
    }
}
