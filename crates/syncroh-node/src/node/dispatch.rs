// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The messages the event loop takes besides control calls: results from the tasks it started
//! ([`Internal`]) and session events, each handed to its handler.

use syncroh_core::crypto::Fingerprint;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::ScanScope;
use tracing::debug;

use super::run::Engine;
use super::scans::{ScanOrigin, ScanOutput};
use crate::storage::{StepOutcome, StorageError};
use crate::store::BatchOutcome;
use crate::transport::{ContentPlace, Session, SessionError, SessionEvent};

/// Results from tasks the loop started. `generation` tells a folder's current run from one
/// that was stopped or restarted since; results for an old run are dropped.
pub(super) enum Internal {
    Scanned {
        folder: String,
        generation: u64,
        scope: ScanScope,
        outcome: Result<ScanOutput, StorageError>,
    },
    Stepped {
        folder: String,
        generation: u64,
        path: NfcPath,
        planned_copy: bool,
        /// The content a replace step puts at the path, and where.
        content: Option<([u8; 32], ContentPlace)>,
        outcome: Result<StepOutcome, StorageError>,
    },
    /// A fetch finished: the content is verified and complete in `.syncroh/tmp`.
    Fetched {
        folder: String,
        generation: u64,
        content: [u8; 32],
        fetch: u64,
    },
    /// Whole-file reuse found no copy of the content on this device (`reuse.rs`).
    NotLocal {
        folder: String,
        generation: u64,
        content: [u8; 32],
        fetch: u64,
    },
    FetchFailed {
        folder: String,
        generation: u64,
        content: [u8; 32],
        fetch: u64,
        /// The member that left the attempt last, if any took part.
        peer: Option<Fingerprint>,
        error: String,
        /// The members that answered they do not hold the content.
        not_found: Vec<Fingerprint>,
    },
    /// A scan request made outside the planner.
    Rescan {
        folder: String,
        generation: u64,
        scope: ScanScope,
        kind: RescanKind,
    },
    RetryFetches,
    Dialed {
        peer: Fingerprint,
        outcome: Result<Session, SessionError>,
    },
    /// A session from an accept or an enrollment dial.
    Session(Session),
    LinkClosed {
        peer: Fingerprint,
        link: u64,
        /// Another session with the peer took this one's place.
        replaced: bool,
    },
    HandoverExpired {
        peer: Fingerprint,
        token: u64,
    },
    Redial(Fingerprint),
    /// A `sync_once` call's wait for dials is over; the loop checks its callers.
    DialWaitOver,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RescanKind {
    /// The watcher or a timer.
    Background,
    /// Files that changed while hashed, after a pause.
    UnhashedRetry,
    /// A failed scan, after a pause.
    FailedRetry,
    /// A restored trash entry.
    Restored,
}

impl Engine {
    pub(super) async fn on_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::PeerConnected { peer } => debug!(%peer, "peer connected"),
            SessionEvent::PeerDisconnected { peer, reason } => {
                debug!(%peer, reason, "peer disconnected");
            }
            SessionEvent::LogChanged { spec } => self.spec_changed(spec).await,
            SessionEvent::ClusterChanged => self.events.cluster(),
            SessionEvent::RemoteBatch {
                peer,
                batch,
                stored,
                pushed,
            } => {
                self.batch_arrived(&batch);
                let folder = batch.folder.clone();
                // Relayed only once the planner took it in without rejecting it, so the content
                // it asks for is marked as being fetched before any peer that hears of it can
                // ask this device, and a batch this device refuses goes no further.
                let relay = pushed && stored == BatchOutcome::New && batch.author != self.me;
                let relayed = relay.then(|| batch.clone());
                let taken = self.feed_batch(&folder, batch).await;
                if let Some(batch) = relayed.filter(|_| taken) {
                    self.relay(&batch, peer);
                }
            }
            SessionEvent::BatchesDone {
                peer,
                folder,
                denied,
            } => self.on_batches_done(peer, &folder, denied),
            SessionEvent::AcksChanged { folder } => self.acks_changed(&folder),
            SessionEvent::PeerHolds {
                peer,
                folder,
                content,
            } => self.peer_holds(peer, &folder, &content),
        }
    }

    pub(super) async fn on_internal(&mut self, message: Internal) {
        match message {
            Internal::Scanned {
                folder,
                generation,
                scope,
                outcome,
            } => self.on_scanned(&folder, generation, scope, outcome).await,
            Internal::Stepped {
                folder,
                generation,
                path,
                planned_copy,
                content,
                outcome,
            } => {
                let step = super::commands::StepDone {
                    path,
                    planned_copy,
                    content,
                };
                self.on_stepped(&folder, generation, step, outcome).await;
            }
            Internal::Fetched {
                folder,
                generation,
                content,
                fetch,
            } => self.on_fetched(&folder, generation, content, fetch).await,
            Internal::NotLocal {
                folder,
                generation,
                content,
                fetch,
            } => self.on_not_local(&folder, generation, content, fetch),
            Internal::FetchFailed {
                folder,
                generation,
                content,
                fetch,
                peer,
                error,
                not_found,
            } => {
                let failure = super::fetches::FetchFailure {
                    fetch,
                    peer,
                    error,
                    not_found,
                };
                self.on_fetch_failed(&folder, generation, content, failure);
            }
            Internal::Rescan {
                folder,
                generation,
                scope,
                kind,
            } => self.on_rescan(&folder, generation, scope, kind),
            Internal::RetryFetches => {
                self.fetch_retry_at = None;
                let folders: Vec<String> = self.folders.keys().cloned().collect();
                for folder in folders {
                    self.pump_fetches(&folder);
                }
            }
            Internal::Dialed { peer, outcome } => self.on_dialed(peer, outcome),
            Internal::Session(session) => self.on_session(session),
            Internal::LinkClosed {
                peer,
                link,
                replaced,
            } => self.on_link_closed(peer, link, replaced),
            Internal::HandoverExpired { peer, token } => self.on_handover_expired(peer, token),
            Internal::Redial(peer) => self.redial(peer),
            Internal::DialWaitOver => {}
        }
    }

    fn on_rescan(&mut self, folder: &str, generation: u64, scope: ScanScope, kind: RescanKind) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        if kind == RescanKind::UnhashedRetry {
            runtime.delayed_rescans = runtime.delayed_rescans.saturating_sub(1);
        }
        let origin = match kind {
            RescanKind::Restored => ScanOrigin::Required,
            _ => ScanOrigin::Background,
        };
        let paths = match &scope {
            ScanScope::Paths(paths) if kind == RescanKind::UnhashedRetry => paths.clone(),
            _ => Vec::new(),
        };
        if let Some(seq) = self.queue_scan(folder, scope, origin)
            && !paths.is_empty()
        {
            self.sync_retry_queued(folder, generation, seq, &paths);
        }
    }
}
