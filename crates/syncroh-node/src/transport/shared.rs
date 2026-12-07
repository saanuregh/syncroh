// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! State shared by the [`super::Transport`] and every session: the verified log, a snapshot of
//! what it grants, the registry of live sessions, and the folders this device serves.
//!
//! Locks: the log sits behind an async mutex that only log writers take, always on blocking
//! threads, so up to [`syncroh_core::log::MAX_LOG_ENTRIES`] signature checks and the store commit
//! never hold up a runtime worker. Everything that only reads trust takes the [`Trust`]
//! snapshot, swapped under a brief lock after each change.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use iroh::EndpointId;
use iroh::endpoint::{Endpoint, VarInt};
use syncroh_core::crypto::{Fingerprint, PublicKey, SigningKey};
use syncroh_core::log::{Accepted, Entry, Log, LogHash};
use syncroh_core::policy::{Action, Authorizer, Decision, PolicyError, Principal, Resource};
use syncroh_core::spec::EffectiveSpec;
use tokio::sync::mpsc;
use tracing::warn;

use super::session::Link;
use super::{ClusterIdentity, ContentLocator, Located, SessionError, SessionEvent, close_code};
use crate::protocol::{Message, Role};
use crate::storage::FolderHandle;
use crate::store::Store;
use crate::transfer::{OutboardCache, Transfers};

/// What the log grants now; replaced whole after every log change.
pub(crate) struct Trust {
    pub(crate) spec: EffectiveSpec,
    pub(crate) authorizer: Authorizer,
    pub(crate) heads: Vec<LogHash>,
    /// Every stored entry hash, and the head of the snapshot the log starts from, for log
    /// requests ([`Log::held_hashes`]).
    pub(crate) hashes: Arc<BTreeSet<LogHash>>,
    /// A late entry the log refused ([`Log::refused_late`]); cluster changes are frozen
    /// while there is one.
    pub(crate) refused_late: Option<LogHash>,
}

impl Trust {
    pub(crate) fn device_for_endpoint(&self, endpoint_id: &EndpointId) -> Option<Fingerprint> {
        self.spec
            .devices
            .iter()
            .find(|(_, device)| device.endpoint_id == *endpoint_id.as_bytes())
            .map(|(fingerprint, _)| *fingerprint)
    }

    pub(crate) fn may_read(&self, peer: &Fingerprint, folder: &str) -> bool {
        let resource = Resource::Folder(folder.to_owned());
        self.authorizer
            .check(&Principal(*peer), Action::Read, &resource)
            == Decision::Allow
    }

    /// Whether `author` may write or delete in `folder` as a whole; a batch from an author
    /// who may do neither is never stored or relayed.
    pub(crate) fn may_change(&self, author: &Fingerprint, folder: &str) -> bool {
        let resource = Resource::Folder(folder.to_owned());
        [Action::Write, Action::Delete].into_iter().any(|action| {
            self.authorizer
                .check(&Principal(*author), action, &resource)
                == Decision::Allow
        })
    }
}

/// Enrollment setups an unenrolled device runs at once; more are refused, since anyone can
/// open one before a hello verifies.
pub(crate) const MAX_ENROLLMENT_SETUPS: usize = 4;

/// What a log change touched.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LogUpdate {
    pub(crate) spec_changed: bool,
    pub(crate) heads_changed: bool,
    /// Some entry was placed in the log, stored now or before; late entries the log cannot
    /// check are not.
    pub(crate) placed: bool,
}

pub(crate) struct Shared {
    pub(crate) endpoint: Endpoint,
    pub(crate) identity: SigningKey,
    pub(crate) device: Fingerprint,
    /// The pinned root the log is verified from.
    pub(crate) root: Fingerprint,
    /// What hellos and batch signatures bind: the genesis root fingerprint.
    pub(crate) cluster_id: Fingerprint,
    pub(crate) store: Arc<Store>,
    /// `None` until the device is enrolled (`super::enroll`).
    pub(crate) log: tokio::sync::Mutex<Option<Log>>,
    trust: Mutex<Arc<Trust>>,
    content: ContentLocator,
    folders: Mutex<HashMap<String, FolderHandle>>,
    pub(crate) transfers: Transfers,
    pub(crate) outboards: OutboardCache,
    sessions: Mutex<HashMap<Fingerprint, Arc<Link>>>,
    /// The log heads each peer last announced, kept after it disconnects (decision 26:
    /// `cluster status` shows which spec version each device runs).
    peer_heads: Mutex<BTreeMap<Fingerprint, Vec<LogHash>>>,
    /// The protocol version each peer announced in its last verified hello, kept after it
    /// disconnects, for the version gate of cluster changes.
    peer_protocols: Mutex<BTreeMap<Fingerprint, u16>>,
    next_link: AtomicU64,
    /// Setups of enrollment sessions, which an unenrolled device runs before it knows who
    /// dialed; at most [`MAX_ENROLLMENT_SETUPS`] at once.
    pub(crate) enrollments: tokio::sync::Semaphore,
    events: mpsc::Sender<SessionEvent>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("transport state lock poisoned")
}

impl Shared {
    pub(crate) fn new(
        endpoint: Endpoint,
        identity: SigningKey,
        cluster: ClusterIdentity,
        store: Arc<Store>,
        content: ContentLocator,
        events: mpsc::Sender<SessionEvent>,
        allow_unenrolled: bool,
    ) -> Result<Shared, SessionError> {
        let entries = store.log_entries()?;
        let (log, trust) = if entries.is_empty() && allow_unenrolled {
            (None, unenrolled_trust()?)
        } else {
            let mut log = Log::verify_from_root(&cluster.root, &entries)?;
            log.note_pruned(store.archived_log_hashes()?);
            let spec = log.current_spec();
            // As after a log change: rules that fail to load deny everything until a later
            // entry fixes them, rather than keeping the daemon from starting. The planners
            // report it per folder (`PolicyUnavailable`).
            let authorizer = match Authorizer::new(&spec) {
                Ok(authorizer) => authorizer,
                Err(error) => {
                    tracing::warn!(
                        error = %crate::text::error_chain(&error),
                        "the cluster spec's policy does not load; denying every request"
                    );
                    deny_all()?
                }
            };
            let trust = Trust {
                authorizer,
                spec,
                heads: log.heads(),
                hashes: Arc::new(log.held_hashes()),
                refused_late: None,
            };
            (Some(log), trust)
        };
        Ok(Shared {
            endpoint,
            device: identity.public().fingerprint(),
            identity,
            root: cluster.root,
            cluster_id: cluster.id,
            store,
            log: tokio::sync::Mutex::new(log),
            trust: Mutex::new(Arc::new(trust)),
            content,
            folders: Mutex::default(),
            transfers: Transfers::default(),
            outboards: OutboardCache::default(),
            sessions: Mutex::default(),
            peer_heads: Mutex::default(),
            peer_protocols: Mutex::default(),
            next_link: AtomicU64::new(0),
            enrollments: tokio::sync::Semaphore::new(MAX_ENROLLMENT_SETUPS),
            events,
        })
    }

    /// Whether the device holds a membership log.
    pub(crate) fn enrolled(&self) -> bool {
        !self.trust().heads.is_empty()
    }

    /// Blocking. Takes in the first log, verified by `super::enroll`, storing the entries it
    /// holds before it is used. Refused once a log exists.
    pub(crate) fn enroll(&self, log: Log) -> Result<LogUpdate, SessionError> {
        let mut current = self.log.blocking_lock();
        if current.is_some() {
            return Err(SessionError::Unexpected(
                "the device was enrolled meanwhile",
            ));
        }
        let entries: Vec<Entry> = log.entries().cloned().collect();
        self.store.put_log_entries(&entries)?;
        let (update, refreshed) = self.refresh(&log);
        *current = Some(log);
        refreshed.map(|()| update)
    }

    pub(crate) fn trust(&self) -> Arc<Trust> {
        lock(&self.trust).clone()
    }

    pub(crate) fn may_read(&self, peer: &Fingerprint, folder: &str) -> bool {
        self.trust().may_read(peer, folder)
    }

    pub(crate) fn add_folder(&self, id: &str, folder: FolderHandle) {
        lock(&self.folders).insert(id.to_owned(), folder);
    }

    pub(crate) fn remove_folder(&self, id: &str) {
        lock(&self.folders).remove(id);
    }

    pub(crate) fn folder(&self, id: &str) -> Option<FolderHandle> {
        lock(&self.folders).get(id).cloned()
    }

    /// The registered folder `id` and what it knows of `content`.
    pub(crate) fn locate(&self, id: &str, content: &[u8; 32]) -> Option<(FolderHandle, Located)> {
        let folder = self.folder(id)?;
        Some((folder, (self.content)(id, content)?))
    }

    /// Records the heads `peer` announced in a log exchange or a later push.
    pub(crate) fn note_peer_heads(&self, peer: Fingerprint, heads: &[LogHash]) {
        lock(&self.peer_heads).insert(peer, heads.to_vec());
    }

    pub(crate) fn peer_heads(&self) -> BTreeMap<Fingerprint, Vec<LogHash>> {
        lock(&self.peer_heads).clone()
    }

    /// Records the protocol version in `peer`'s verified hello.
    pub(crate) fn note_peer_protocol(&self, peer: Fingerprint, version: u16) {
        lock(&self.peer_protocols).insert(peer, version);
    }

    pub(crate) fn peer_protocols(&self) -> BTreeMap<Fingerprint, u16> {
        lock(&self.peer_protocols).clone()
    }

    /// Stores the public key of a device whose hello verified, so an admin can later certify
    /// it. A failure only costs that ability, so it is logged rather than ending the session.
    pub(crate) async fn remember_key(self: &Arc<Self>, key: PublicKey) {
        let store = self.store.clone();
        let stored = super::blocking(move || -> Result<(), crate::store::StoreError> {
            if store.peer_key(&key.fingerprint())?.is_none() {
                store.put_peer_key(&key)?;
            }
            Ok(())
        })
        .await;
        if let Err(error) = stored {
            warn!(error = %crate::text::error_chain(&error), "storing a peer's public key");
        }
    }

    pub(crate) fn next_link_id(&self) -> u64 {
        self.next_link.fetch_add(1, Ordering::Relaxed)
    }

    /// Sends an event; a caller that dropped the receiver gets none.
    pub(crate) async fn emit(&self, event: SessionEvent) {
        let _ = self.events.send(event).await;
    }

    /// Blocking. Verifies `entries` in order through the log, stores the new ones in one
    /// commit (with the pruning, when the log now starts from a newer snapshot), and
    /// refreshes the trust snapshot. Stops at the first entry that fails; the valid ones
    /// before it are kept. The update is returned also with an error.
    pub(crate) fn apply_entries(
        &self,
        entries: Vec<Entry>,
    ) -> (LogUpdate, Result<(), SessionError>) {
        let mut guard = self.log.blocking_lock();
        let Some(log) = guard.as_mut() else {
            let error = SessionError::Unexpected("log entries before enrollment");
            return (LogUpdate::default(), Err(error));
        };
        self.apply_entries_to(log, entries)
    }

    /// Blocking. [`Shared::apply_entries`] for a caller that holds the log lock.
    pub(crate) fn apply_entries_to(
        &self,
        log: &mut Log,
        entries: Vec<Entry>,
    ) -> (LogUpdate, Result<(), SessionError>) {
        let start = log.start_hash();
        let mut added = Vec::new();
        let mut placed = false;
        let mut result = Ok(());
        for entry in entries {
            match log.accept(entry.clone()) {
                Ok(Accepted::Refused | Accepted::Unplaced) => {}
                Ok(Accepted::AlreadyKnown) => placed = true,
                Ok(_) => {
                    placed = true;
                    added.push(entry);
                }
                Err(error) => {
                    result = Err(error.into());
                    break;
                }
            }
        }
        if let Err(error) = self.persist(log, start, &added) {
            // Never let the log in memory run ahead of the store: rebuild it from disk.
            result = Err(error.into());
            match self.stored_log() {
                Ok(rebuilt) => *log = rebuilt,
                Err(error) => return (LogUpdate::default(), Err(error)),
            }
        }
        let (mut update, refreshed) = self.refresh(log);
        update.placed = placed;
        (update, result.and(refreshed))
    }

    /// Stores what `log` gained since it started from `start`: the `added` entries, or, when
    /// it now starts from a newer snapshot, the whole log in place of the old one.
    fn persist(
        &self,
        log: &Log,
        start: LogHash,
        added: &[Entry],
    ) -> Result<(), crate::store::StoreError> {
        if log.start_hash() != start {
            let kept: Vec<Entry> = log.entries().cloned().collect();
            self.store.rebase_log(&kept, added)?;
        } else if !added.is_empty() {
            self.store.put_log_entries(added)?;
        }
        Ok(())
    }

    /// Blocking. The stored log, verified from the pinned root, knowing what was pruned.
    fn stored_log(&self) -> Result<Log, SessionError> {
        let mut log = Log::verify_from_root(&self.root, &self.store.log_entries()?)?;
        log.note_pruned(self.store.archived_log_hashes()?);
        Ok(log)
    }

    /// Blocking. Feeds every stored entry through the log, under the log lock, so an entry a
    /// session accepted meanwhile is never dropped, then stores the pruning if the log now
    /// starts from a newer snapshot.
    pub(crate) fn reload_log(&self) -> Result<LogUpdate, SessionError> {
        let mut guard = self.log.blocking_lock();
        let stored = self.store.log_entries()?;
        let log = match guard.as_mut() {
            Some(log) => {
                let start = log.start_hash();
                for entry in stored {
                    log.accept(entry)?;
                }
                self.persist(log, start, &[])?;
                log
            }
            None if stored.is_empty() => return Ok(LogUpdate::default()),
            None => guard.insert(self.stored_log()?),
        };
        let (update, refreshed) = self.refresh(log);
        refreshed.map(|()| update)
    }

    /// Rebuilds the snapshot from `log`. If the new rules fail to load, every request is denied
    /// until a later entry fixes them, and the error is returned.
    fn refresh(&self, log: &Log) -> (LogUpdate, Result<(), SessionError>) {
        let old = self.trust();
        let heads = log.heads();
        let spec = log.current_spec();
        let update = LogUpdate {
            spec_changed: spec != old.spec,
            heads_changed: heads != old.heads,
            placed: false,
        };
        let refused_late = log.refused_late();
        if !update.spec_changed && !update.heads_changed && refused_late == old.refused_late {
            return (update, Ok(()));
        }
        let hashes = Arc::new(log.held_hashes());
        let (authorizer, result) = match Authorizer::new(&spec) {
            Ok(authorizer) => (authorizer, Ok(())),
            Err(error) => match deny_all() {
                Ok(authorizer) => (authorizer, Err(error.into())),
                Err(deny_error) => return (update, Err(deny_error.into())),
            },
        };
        *lock(&self.trust) = Arc::new(Trust {
            spec,
            authorizer,
            heads,
            hashes,
            refused_late,
        });
        (update, result)
    }

    /// After a log change: tells the caller about a changed spec (unless it made the change),
    /// closes sessions with devices the spec no longer lists and pushes new heads to the rest,
    /// and drops the acknowledgements of devices no longer members.
    pub(crate) async fn log_updated(&self, update: LogUpdate, from_peer: bool) {
        if !update.spec_changed && !update.heads_changed {
            return;
        }
        if update.spec_changed {
            self.prune_acks().await;
        }
        let trust = self.trust();
        for link in self.links() {
            if trust.device_for_endpoint(&link.endpoint_id) != Some(link.peer) {
                link.conn.close(
                    VarInt::from_u32(close_code::NOT_ENROLLED),
                    b"removed from the cluster",
                );
            } else if update.heads_changed {
                let heads = trust.heads.clone();
                // A full queue closes that session; nothing else to do here.
                let _ = link.push(Message::LogHeads { heads });
            }
        }
        if update.spec_changed && from_peer {
            self.emit(SessionEvent::LogChanged {
                spec: trust.spec.clone(),
            })
            .await;
        }
    }

    /// Makes `link` the device's session, closing the one it replaces. Simultaneous dials in
    /// both directions keep the connection dialed by the lower fingerprint on both sides;
    /// otherwise the newer connection wins. Refused when the spec no longer lists the peer.
    pub(crate) fn register(&self, link: &Arc<Link>) -> Result<(), SessionError> {
        let mut sessions = lock(&self.sessions);
        if self.trust().device_for_endpoint(&link.endpoint_id) != Some(link.peer) {
            return Err(SessionError::NotEnrolled(link.endpoint_id));
        }
        if let Some(old) = sessions.get(&link.peer) {
            let dialer = |l: &Link| match l.role {
                Role::Dialer => self.device,
                Role::Acceptor => l.peer,
            };
            let old_alive = old.conn.close_reason().is_none();
            if old_alive && old.role != link.role && dialer(old) < dialer(link) {
                return Err(SessionError::Replaced);
            }
        }
        if let Some(old) = sessions.insert(link.peer, link.clone()) {
            old.replaced.store(true, Ordering::Release);
            old.conn
                .close(VarInt::from_u32(close_code::REPLACED), b"replaced");
        }
        Ok(())
    }

    /// Every registered session.
    pub(crate) fn links(&self) -> Vec<Arc<Link>> {
        lock(&self.sessions).values().cloned().collect()
    }

    /// Removes `link` if it is still the device's session; returns whether it was.
    pub(crate) fn unregister(&self, link: &Link) -> bool {
        let mut sessions = lock(&self.sessions);
        if sessions
            .get(&link.peer)
            .is_some_and(|current| current.id == link.id)
        {
            sessions.remove(&link.peer);
            return true;
        }
        false
    }
}

/// What an unenrolled device grants: nothing, to nobody.
fn unenrolled_trust() -> Result<Trust, SessionError> {
    Ok(Trust {
        spec: empty_spec(),
        authorizer: deny_all()?,
        heads: Vec::new(),
        hashes: Arc::default(),
        refused_late: None,
    })
}

fn empty_spec() -> EffectiveSpec {
    EffectiveSpec {
        devices: Default::default(),
        admins: Default::default(),
        folders: Default::default(),
        approvals: 1,
        policy_sets: vec![Vec::new()],
        absence_limit_days: syncroh_core::spec::DEFAULT_ABSENCE_LIMIT_DAYS,
    }
}

/// Rules that allow nothing, for when the spec's own rules fail to load.
fn deny_all() -> Result<Authorizer, PolicyError> {
    Authorizer::new(&empty_spec())
}
