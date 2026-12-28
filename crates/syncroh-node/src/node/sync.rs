// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `sync_once`: a caller waits for the work its call started, not for the node to go quiet.
//!
//! A call is armed once no dial is in flight, or after [`DIAL_WAIT`] at most: a dial to a
//! device that is offline can take far longer to fail, and the call then goes on with the
//! peers that are connected. Arming queues a full scan and starts a pull round in every
//! folder, and records their numbers. The call is answered when, in each
//! folder still running under the same generation:
//!
//! - a scan covering its full scan finished, and so did every scan the planner asked for
//!   since (watcher and timer scans are not waited for);
//! - files that scan found changing while hashed got one retry, and those still changing then
//!   are reported in [`SyncReport::still_changing`] instead of waited for;
//! - its pull round, and any round in progress, finished;
//! - no disk step is in flight and no fetch is busy (a fetch counts only while it runs or can
//!   be retried with a connected peer);
//! - no local delete waits for the delete guard to judge it (M3 decision 22), so a delete the
//!   call found has been sent or held when it returns.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use syncroh_core::paths::NfcPath;
use syncroh_core::planner::ScanScope;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::folder::FolderRuntime;
use super::run::{Engine, Internal};
use super::scans::ScanOrigin;
use super::{NodeError, SyncReport};

/// How long a call waits for dials in flight before it arms anyway.
const DIAL_WAIT: Duration = Duration::from_secs(2);

pub(super) struct SyncWaiter {
    reply: oneshot::Sender<Result<SyncReport, NodeError>>,
    /// When the call came, for [`DIAL_WAIT`].
    since: Instant,
    /// Empty until armed.
    folders: Option<BTreeMap<String, FolderWait>>,
    still_changing: Vec<(String, NfcPath)>,
}

#[derive(Clone)]
struct FolderWait {
    generation: u64,
    scan: u64,
    round: u64,
    retry: Retry,
}

#[derive(Clone)]
enum Retry {
    /// The full scan has not finished.
    Pending,
    /// It found these files changing; their retry is not queued yet.
    Waiting(BTreeSet<NfcPath>),
    /// Their retry is request `seq`.
    Scanning {
        seq: u64,
        paths: BTreeSet<NfcPath>,
    },
    Done,
}

impl Engine {
    pub(super) fn add_sync_waiter(
        &mut self,
        reply: oneshot::Sender<Result<SyncReport, NodeError>>,
    ) {
        if self.stopping.is_some() {
            return;
        }
        self.sync_waiters.push(SyncWaiter {
            reply,
            since: Instant::now(),
            folders: None,
            still_changing: Vec::new(),
        });
        self.dial_missing();
        let internal = self.internal.clone();
        tokio::spawn(async move {
            tokio::time::sleep(DIAL_WAIT).await;
            // Wakes the loop, which then arms the call if dials still hold it.
            let _ = internal.send(Internal::DialWaitOver);
        });
    }

    /// Arms new callers once no dial is in flight and answers the ones whose work is done.
    pub(super) async fn check_sync_waiters(&mut self) {
        if self.sync_waiters.is_empty() || self.stopping.is_some() {
            return;
        }
        let unarmed: Vec<Instant> = self
            .sync_waiters
            .iter()
            .filter(|waiter| waiter.folders.is_none())
            .map(|waiter| waiter.since)
            .collect();
        let waited = unarmed.iter().any(|since| since.elapsed() >= DIAL_WAIT);
        if !unarmed.is_empty() && (self.peers.dialing.is_empty() || waited) {
            let waits = self.arm();
            for waiter in &mut self.sync_waiters {
                waiter.folders.get_or_insert_with(|| waits.clone());
            }
            self.drain_pending().await;
        }
        if !self.pending.is_empty() {
            return;
        }
        let mut answered = Vec::new();
        for (index, waiter) in self.sync_waiters.iter().enumerate() {
            let Some(folders) = &waiter.folders else {
                continue;
            };
            if folders.iter().all(|(id, wait)| self.folder_done(id, wait)) {
                answered.push(index);
            }
        }
        if answered.is_empty() {
            return;
        }
        self.save_dirty().await;
        self.send_acks(true).await;
        self.feed_acks(true).await;
        for index in answered.into_iter().rev() {
            let waiter = self.sync_waiters.remove(index);
            let _ = waiter.reply.send(Ok(SyncReport {
                still_changing: waiter.still_changing,
            }));
        }
    }

    fn arm(&mut self) -> BTreeMap<String, FolderWait> {
        let ids: Vec<String> = self.folders.keys().cloned().collect();
        let mut waits = BTreeMap::new();
        for id in ids {
            let scan = self.queue_scan(&id, ScanScope::Full, ScanOrigin::Required);
            self.start_pull(&id, None);
            let Some(runtime) = self.folders.get(&id) else {
                continue;
            };
            waits.insert(
                id,
                FolderWait {
                    generation: runtime.generation,
                    scan: scan.unwrap_or(0),
                    round: runtime.rounds_started,
                    retry: if scan.is_some() {
                        Retry::Pending
                    } else {
                        Retry::Done
                    },
                },
            );
        }
        waits
    }

    fn folder_done(&self, id: &str, wait: &FolderWait) -> bool {
        let Some(runtime) = self.folders.get(id) else {
            return true;
        };
        if runtime.generation != wait.generation || !runtime.takes_work() {
            return true;
        }
        let members = self.peers.reachable_members(&self.spec, id, &self.me);
        matches!(wait.retry, Retry::Done)
            && runtime.scan_done >= wait.scan.max(runtime.scan_required)
            && runtime.round.is_none()
            && runtime.rounds_finished >= wait.round
            && runtime.steps.is_empty()
            && !runtime.deletes_gathered()
            && !runtime
                .fetches
                .values()
                .any(|fetch| FolderRuntime::fetch_busy(fetch, &members))
    }

    /// Whether a `sync_once` caller waits on the scan of `folder` covering requests up to
    /// `upto` to learn which files to retry.
    pub(super) fn sync_waits_on_scan(&self, folder: &str, generation: u64, upto: u64) -> bool {
        self.sync_waiters.iter().any(|waiter| {
            waiter
                .folders
                .as_ref()
                .and_then(|folders| folders.get(folder))
                .is_some_and(|wait| {
                    wait.generation == generation
                        && matches!(wait.retry, Retry::Pending)
                        && upto >= wait.scan
                })
        })
    }

    /// A scan of `folder` covering requests up to `upto` finished, with these files changing
    /// while hashed.
    pub(super) fn sync_scan_finished(
        &mut self,
        folder: &str,
        generation: u64,
        upto: u64,
        unhashed: &[NfcPath],
    ) {
        for waiter in &mut self.sync_waiters {
            let Some(wait) = waiter
                .folders
                .as_mut()
                .and_then(|folders| folders.get_mut(folder))
                .filter(|wait| wait.generation == generation)
            else {
                continue;
            };
            match &wait.retry {
                Retry::Pending if upto >= wait.scan => {
                    wait.retry = if unhashed.is_empty() {
                        Retry::Done
                    } else {
                        Retry::Waiting(unhashed.iter().cloned().collect())
                    };
                }
                Retry::Scanning { seq, paths } if upto >= *seq => {
                    let still = paths.iter().filter(|path| unhashed.contains(path));
                    waiter
                        .still_changing
                        .extend(still.map(|path| (folder.to_owned(), path.clone())));
                    wait.retry = Retry::Done;
                }
                _ => {}
            }
        }
    }

    /// The retry of files that changed while hashed was queued as request `seq`.
    pub(super) fn sync_retry_queued(
        &mut self,
        folder: &str,
        generation: u64,
        seq: u64,
        paths: &[NfcPath],
    ) {
        for waiter in &mut self.sync_waiters {
            let Some(wait) = waiter
                .folders
                .as_mut()
                .and_then(|folders| folders.get_mut(folder))
                .filter(|wait| wait.generation == generation)
            else {
                continue;
            };
            if let Retry::Waiting(waiting) = &wait.retry
                && paths.iter().any(|path| waiting.contains(path))
            {
                wait.retry = Retry::Scanning {
                    seq,
                    paths: waiting.clone(),
                };
            }
        }
    }
}
