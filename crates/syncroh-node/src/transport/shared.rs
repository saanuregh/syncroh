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

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use iroh::endpoint::{Endpoint, VarInt};
use syncroh_core::crypto::{Fingerprint, PublicKey, SigningKey};
use syncroh_core::log::{Accepted, Entry, Log, LogError, LogHash};
use syncroh_core::policy::Authorizer;
use tokio::sync::{mpsc, watch};
use tracing::warn;

use super::session::Link;
use super::{
    ClusterIdentity, ContentLocator, Located, SessionError, SessionEvent, Transport, close_code,
};
use crate::protocol::{Message, Role, Version};
use crate::storage::FolderHandle;
use crate::store::{Store, StoreError};
use crate::sync_util::lock;
use crate::transfer::{OutboardCache, Transfers};

use super::trust::{Trust, deny_all, unenrolled_trust};

/// [`Shared::root`] and [`Shared::cluster_id`] before a root is pinned.
fn unpinned() -> Fingerprint {
    Fingerprint::from_bytes([0; syncroh_core::crypto::FINGERPRINT_LEN])
}

/// Enrollment setups an unenrolled device runs at once; more are refused, since anyone can
/// open one before a hello verifies.
pub(crate) const MAX_ENROLLMENT_SETUPS: usize = 4;

/// What a log change touched.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LogUpdate {
    pub(crate) spec_changed: bool,
    pub(crate) heads_changed: bool,
    /// `refused_late` changed (a late entry for pruned history froze or unfroze cluster changes).
    pub(crate) refused_changed: bool,
    /// Some entry was placed in the log, stored now or before; late entries the log cannot
    /// check are not.
    pub(crate) placed: bool,
    /// Stored entries moved to the log archive because the log now starts from a newer
    /// snapshot.
    pub(crate) archived: usize,
}

pub(crate) struct Shared {
    pub(crate) endpoint: Endpoint,
    pub(crate) identity: SigningKey,
    pub(crate) device: Fingerprint,
    /// The pinned root the log is verified from, and what hellos and batch signatures bind.
    /// Unset only on a device that pins no root yet, until it joins a cluster
    /// ([`super::Transport::set_cluster`]); such a device holds no log.
    cluster: OnceLock<ClusterIdentity>,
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
    /// The newest protocol version this device offers and accepts
    /// ([`super::Transport::set_newest_protocol`]).
    newest_protocol: Mutex<Version>,
    next_link: AtomicU64,
    /// Setups of enrollment sessions, which an unenrolled device runs before it knows who
    /// dialed; at most [`MAX_ENROLLMENT_SETUPS`] at once.
    pub(crate) enrollments: tokio::sync::Semaphore,
    events: mpsc::Sender<SessionEvent>,
    /// How many streams send content to other devices now.
    serving: watch::Sender<usize>,
}

/// Counts one stream of [`Shared::serving`] until it is dropped.
pub(crate) struct ServingGuard<'a>(&'a watch::Sender<usize>);

impl Drop for ServingGuard<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|streams| *streams -= 1);
    }
}

impl Shared {
    pub(crate) fn serving(&self) -> ServingGuard<'_> {
        self.serving.send_modify(|streams| *streams += 1);
        ServingGuard(&self.serving)
    }

    pub(crate) fn watch_serving(&self) -> watch::Receiver<usize> {
        self.serving.subscribe()
    }

    pub(crate) fn new(
        endpoint: Endpoint,
        identity: SigningKey,
        cluster: Option<ClusterIdentity>,
        store: Arc<Store>,
        content: ContentLocator,
        events: mpsc::Sender<SessionEvent>,
        allow_unenrolled: bool,
    ) -> Result<Shared, SessionError> {
        let (log, trust) = if allow_unenrolled && store.log_entries()?.is_empty() {
            (None, unenrolled_trust()?)
        } else {
            let root = cluster
                .ok_or(SessionError::Unexpected(
                    "a membership log needs a pinned root",
                ))?
                .root;
            let log = Shared::load_log::<SessionError>(&store, &root, None)?;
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
                head_root: Some(log.head_root()),
            };
            (Some(log), trust)
        };
        Ok(Shared {
            endpoint,
            device: identity.public().fingerprint(),
            identity,
            cluster: cluster.map_or_else(OnceLock::new, OnceLock::from),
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
            newest_protocol: Mutex::new(Version::CURRENT),
            next_link: AtomicU64::new(0),
            enrollments: tokio::sync::Semaphore::new(MAX_ENROLLMENT_SETUPS),
            events,
            serving: watch::Sender::new(0),
        })
    }

    /// The cluster this device belongs to; `None` before it pins a root.
    pub(crate) fn cluster(&self) -> Option<ClusterIdentity> {
        self.cluster.get().copied()
    }

    /// Pins the cluster of a device that pinned none; refused for another cluster.
    pub(crate) fn set_cluster(&self, cluster: ClusterIdentity) -> Result<(), SessionError> {
        match self.cluster.get_or_init(|| cluster) {
            pinned if *pinned == cluster => Ok(()),
            _ => Err(SessionError::Unexpected("this device pins another cluster")),
        }
    }

    /// The pinned root, and below the cluster ID. Before a root is pinned (no log then), a zero
    /// fingerprint, which no key has, so nothing verifies from it or binds it.
    pub(crate) fn root(&self) -> Fingerprint {
        self.cluster().map_or_else(unpinned, |cluster| cluster.root)
    }

    /// The root on the log head's branch, or the pinned root before enrollment.
    pub(crate) fn head_root(&self) -> Fingerprint {
        self.trust().head_root.unwrap_or_else(|| self.root())
    }

    pub(crate) fn cluster_id(&self) -> Fingerprint {
        self.cluster().map_or_else(unpinned, |cluster| cluster.id)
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
        self.transfers.release_folder(id);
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

    pub(crate) fn newest_protocol(&self) -> Version {
        *lock(&self.newest_protocol)
    }

    pub(crate) fn set_newest_protocol(&self, newest: Version) {
        *lock(&self.newest_protocol) = newest;
        self.endpoint.set_alpns(newest.alpns());
    }

    /// Stores the public key of a device whose hello verified, so an admin can later certify
    /// it. A failure only costs that ability, so it is logged rather than ending the session.
    pub(crate) async fn remember_key(self: &Arc<Self>, key: PublicKey) {
        let shared = self.clone();
        let stored = super::blocking(move || -> Result<(), StoreError> {
            if shared.store.peer_key(&key.fingerprint())?.is_none() {
                shared.store.put_peer_key(&key)?;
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

    /// Blocking. The log in `store`, verified from the pinned `root`, knowing the entries
    /// this device pruned (its log archive) and, frozen as the transport's log is, the late
    /// entry it refused. Every rebuild of the log from the store goes through here.
    /// Generic over the caller's error so a [`LogError`] such as an empty log keeps its own
    /// variant.
    pub(crate) fn load_log<E: From<LogError> + From<StoreError>>(
        store: &Store,
        root: &Fingerprint,
        refused: Option<LogHash>,
    ) -> Result<Log, E> {
        let mut log = Log::verify_from_root(root, &store.log_entries()?)?;
        log.note_pruned(store.archived_log_hashes()?);
        if let Some(refused) = refused {
            log.note_refused(refused);
        }
        Ok(log)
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
            let (start_before, count_before) = (log.start_hash(), log.entry_count());
            match log.accept(entry.clone()) {
                Ok(Accepted::AlreadyKnown) => placed = true,
                Ok(accepted) => {
                    let stored = !matches!(accepted, Accepted::Refused | Accepted::Unplaced);
                    placed |= stored;
                    if log.start_hash() == start_before {
                        // Every entry the log stored: this one, or the rotations a snapshot
                        // carried even when the snapshot itself was not taken.
                        added.extend(log.entries().skip(count_before).cloned());
                    } else if stored {
                        added.push(entry);
                    }
                }
                Err(error) => {
                    result = Err(error.into());
                    break;
                }
            }
        }
        let archived = match self.persist(log, start, &added) {
            Ok(archived) => archived,
            Err(error) => {
                // Never let the log in memory run ahead of the store: rebuild it from disk.
                result = Err(error.into());
                match Shared::load_log(&self.store, &self.root(), log.refused_late()) {
                    Ok(rebuilt) => *log = rebuilt,
                    Err(error) => return (LogUpdate::default(), Err(error)),
                }
                0
            }
        };
        let (mut update, refreshed) = self.refresh(log);
        update.placed = placed;
        update.archived = archived;
        (update, result.and(refreshed))
    }

    /// Stores what `log` gained since it started from `start`: the `added` entries, or, when
    /// it now starts from a newer snapshot, the whole log in place of the old one. Returns
    /// how many stored entries moved to the archive.
    fn persist(&self, log: &Log, start: LogHash, added: &[Entry]) -> Result<usize, StoreError> {
        if log.start_hash() != start {
            let kept: Vec<Entry> = log.entries().cloned().collect();
            return self.store.rebase_log(&kept, added);
        }
        if !added.is_empty() {
            self.store.put_log_entries(added)?;
        }
        Ok(0)
    }

    /// Blocking. Appends entries this device made, under the log lock: `build` checks a copy
    /// of the log and returns the entries it accepted there; they then go through
    /// [`Shared::apply_entries_to`] like a peer's. Nothing is stored when `build` fails.
    fn append_own<E: From<SessionError>>(
        &self,
        build: impl FnOnce(&mut Log) -> Result<Vec<Entry>, E>,
    ) -> (LogUpdate, Result<Vec<Entry>, E>) {
        let mut guard = self.log.blocking_lock();
        let Some(log) = guard.as_mut() else {
            let error = SessionError::Unexpected("no membership log yet");
            return (LogUpdate::default(), Err(error.into()));
        };
        let mut draft = log.clone();
        let entries = match build(&mut draft) {
            Ok(entries) => entries,
            Err(error) => return (LogUpdate::default(), Err(error)),
        };
        let (update, applied) = self.apply_entries_to(log, entries.clone());
        (update, applied.map(|()| entries).map_err(E::from))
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
            None => guard.insert(Shared::load_log::<SessionError>(
                &self.store,
                &self.root(),
                None,
            )?),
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
        let refused_late = log.refused_late();
        let head_root = Some(log.head_root());
        let update = LogUpdate {
            spec_changed: spec != old.spec,
            heads_changed: heads != old.heads,
            refused_changed: refused_late != old.refused_late,
            ..LogUpdate::default()
        };
        if !update.spec_changed
            && !update.heads_changed
            && !update.refused_changed
            && head_root == old.head_root
        {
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
            head_root,
        });
        (update, result)
    }

    /// After a log change: tells the caller about a changed spec (unless it made the change),
    /// closes sessions with devices the spec no longer lists and pushes new heads to the rest,
    /// and drops the acknowledgements of devices no longer members.
    pub(crate) async fn log_updated(self: &Arc<Self>, update: LogUpdate, from_peer: bool) {
        if !update.spec_changed && !update.heads_changed && !update.refused_changed {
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
        if from_peer {
            if update.spec_changed {
                self.emit(SessionEvent::LogChanged {
                    spec: trust.spec.clone(),
                })
                .await;
            } else {
                self.emit(SessionEvent::ClusterChanged).await;
            }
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

impl Transport {
    /// Appends entries this device made (`cluster apply` with the recovery words, `root
    /// rotate`, `cluster snapshot`) through the log every session uses, under its lock, so an
    /// entry a peer sends meanwhile is neither lost nor archived behind that log's back.
    /// `build` checks a copy of the log and returns the entries it accepted there; nothing is
    /// stored when it fails. Pushes the new heads to every session.
    pub(crate) async fn append_own<E>(
        &self,
        build: impl FnOnce(&mut Log) -> Result<Vec<Entry>, E> + Send + 'static,
    ) -> Result<(Vec<Entry>, LogUpdate), E>
    where
        E: From<SessionError> + Send + 'static,
    {
        let worker = self.shared.clone();
        let (update, appended) = super::blocking(move || worker.append_own(build)).await;
        self.shared.log_updated(update, false).await;
        appended.map(|entries| (entries, update))
    }
}
