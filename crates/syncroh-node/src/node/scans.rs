// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Scanning a folder for the event loop: one scan at a time per folder, queued scopes merged,
//! the hash cache fed from each report and stored, unhashed files rescanned after a pause.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{Event, ScanScope};
use tracing::warn;

use super::run::{Engine, Internal, RescanKind};
use crate::scan::{KnownFile, ScanOptions, ScanReport, scan};
use crate::storage::StorageError;
use crate::transport::blocking;

/// How long a file that changed while it was hashed gets to settle before the next try. The
/// pause doubles with each try that finds the path still changing, up to
/// [`MAX_UNHASHED_RETRY`], so a file written for hours is not re-hashed every second.
const UNHASHED_RETRY: Duration = Duration::from_secs(1);
const MAX_UNHASHED_RETRY: Duration = Duration::from_secs(5 * 60);
/// How long a scan that failed waits before it runs again.
const FAILED_SCAN_RETRY: Duration = Duration::from_secs(30);

/// The hash cache value stored per path (`Store::save_known`); [`KnownFile`] in the store.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct CachedHash {
    size: u64,
    mtime_ns: i64,
    ino: u64,
    ctime_ns: i64,
    content: [u8; 32],
}

impl From<KnownFile> for CachedHash {
    fn from(known: KnownFile) -> CachedHash {
        CachedHash {
            size: known.size,
            mtime_ns: known.mtime_ns,
            ino: known.ino,
            ctime_ns: known.ctime_ns,
            content: known.content,
        }
    }
}

impl From<CachedHash> for KnownFile {
    fn from(cached: CachedHash) -> KnownFile {
        KnownFile {
            size: cached.size,
            mtime_ns: cached.mtime_ns,
            ino: cached.ino,
            ctime_ns: cached.ctime_ns,
            content: cached.content,
        }
    }
}

pub(super) type KnownMap = Arc<BTreeMap<NfcPath, KnownFile>>;

/// Who asked for a scan. `sync_once` waits for required scans (the planner's, its own, a
/// restored trash entry, a conflict copy) but not for background ones (the watcher, timers,
/// retries), which a file that keeps changing would never let end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScanOrigin {
    Required,
    Background,
}

/// A finished scan and the hash-cache diff computed off the event loop, before touching the store.
pub(super) struct ScanOutput {
    pub(super) report: ScanReport,
    known_diff: Option<KnownDiff>,
}

impl Engine {
    /// Queues a scan and returns its request number; one scan runs at a time per folder, and
    /// queued scopes merge.
    pub(super) fn queue_scan(
        &mut self,
        folder: &str,
        scope: ScanScope,
        origin: ScanOrigin,
    ) -> Option<u64> {
        let runtime = self.folders.get_mut(folder)?;
        if !runtime.takes_work() || self.stopping.is_some() {
            return None;
        }
        runtime.scan_requested += 1;
        let seq = runtime.scan_requested;
        if origin == ScanOrigin::Required {
            runtime.scan_required = seq;
        }
        runtime.scan_queue.push(scope);
        self.start_scan(folder);
        Some(seq)
    }

    fn start_scan(&mut self, folder: &str) {
        if self.stopping.is_some() {
            return;
        }
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.scan_running || runtime.scan_queue.is_empty() || !runtime.takes_work() {
            return;
        }
        let (Some(handle), Some(rules)) = (runtime.handle.clone(), runtime.rules.clone()) else {
            return;
        };
        let scope = merge_scopes(std::mem::take(&mut runtime.scan_queue));
        runtime.scan_running = true;
        runtime.scan_running_upto = runtime.scan_requested;
        runtime.scan_started = runtime
            .planner
            .as_ref()
            .map(|planner| planner.scan_started());
        let (known, internal) = (runtime.known.clone(), self.internal.clone());
        let (folder, generation) = (folder.to_owned(), runtime.generation);
        tokio::task::spawn_blocking(move || {
            let lookup = |path: &NfcPath| known.get(path).copied();
            let options = ScanOptions {
                known: &lookup,
                ..ScanOptions::new(&rules)
            };
            let outcome = scan(&handle, &scope, &options).map(|report| {
                let known_diff = diff_known(&known, &report);
                ScanOutput { report, known_diff }
            });
            let _ = internal.send(Internal::Scanned {
                folder,
                generation,
                scope,
                outcome,
            });
        });
    }

    pub(super) async fn on_scanned(
        &mut self,
        folder: &str,
        generation: u64,
        scope: ScanScope,
        outcome: Result<ScanOutput, StorageError>,
    ) {
        let Some(runtime) = self.folders.get_mut(folder) else {
            return;
        };
        if runtime.generation != generation {
            return;
        }
        runtime.scan_running = false;
        if self.stopping.is_some() {
            return;
        }
        let upto = runtime.scan_running_upto;
        let mut unhashed = Vec::new();
        match outcome {
            Ok(output) => {
                let mut report = output.report;
                if let Some(diff) = output.known_diff {
                    runtime.known = diff.next;
                    let (store, folder_id) = (self.store.clone(), folder.to_owned());
                    if let Err(error) = blocking(move || {
                        store
                            .save_known(&folder_id, &diff.changed)
                            .and_then(|()| store.remove_known(&folder_id, &diff.removed))
                    })
                    .await
                    {
                        warn!(folder, %error, "updating the hash cache failed");
                    }
                }
                let runtime = self.folders.get_mut(folder).expect("checked above");
                // Steps ran during the scan; the planner rescans the paths they finished at.
                report.result.started = runtime.scan_started;
                unhashed = report.unhashed.clone();
                // A `sync_once` waiting on this scan gets its one retry without the backoff.
                let urgent = self.sync_waits_on_scan(folder, generation, upto);
                let runtime = self.folders.get_mut(folder).expect("checked above");
                let retries = schedule_unhashed(runtime, &report, urgent);
                runtime.delayed_rescans += retries.len();
                for (after, paths) in retries {
                    let kind = RescanKind::UnhashedRetry;
                    let scope = ScanScope::Paths(paths);
                    self.rescan_later(folder, generation, scope, after, kind);
                }
                let runtime = self.folders.get_mut(folder).expect("checked above");
                if scope == ScanScope::Full {
                    runtime.not_scanned_before = std::mem::take(&mut runtime.not_scanned);
                    runtime.prune_step_errors();
                }
                self.feed(folder, Event::Scanned(report.result)).await;
                if let Some(runtime) = self.folders.get_mut(folder) {
                    runtime.not_scanned_before.clear();
                }
            }
            Err(error) if error.is_marker_missing() => {
                self.feed(folder, Event::MarkerMissing).await;
            }
            Err(error) => {
                // The retry runs in the background; `sync_once` counts this attempt as done.
                warn!(folder, %error, "scan failed; retrying later");
                let kind = RescanKind::FailedRetry;
                self.rescan_later(folder, generation, scope, FAILED_SCAN_RETRY, kind);
            }
        }
        if let Some(runtime) = self.folders.get_mut(folder) {
            runtime.scan_done = runtime.scan_done.max(upto);
        }
        self.sync_scan_finished(folder, generation, upto, &unhashed);
        self.start_scan(folder);
    }

    pub(super) fn rescan_later(
        &self,
        folder: &str,
        generation: u64,
        scope: ScanScope,
        after: Duration,
        kind: RescanKind,
    ) {
        let (internal, folder) = (self.internal.clone(), folder.to_owned());
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let _ = internal.send(Internal::Rescan {
                folder,
                generation,
                scope,
                kind,
            });
        });
    }
}

/// Counts a try for each path the scan found changing while hashed, forgets the tries of
/// the paths it covered and did hash (or found gone), and groups the retries by their pause.
fn schedule_unhashed(
    runtime: &mut super::folder::FolderRuntime,
    report: &ScanReport,
    urgent: bool,
) -> BTreeMap<Duration, Vec<NfcPath>> {
    let changing: BTreeSet<&NfcPath> = report.unhashed.iter().collect();
    runtime
        .unhashed_tries
        .retain(|path, _| changing.contains(path) || !report.result.covers(path));
    let mut retries: BTreeMap<Duration, Vec<NfcPath>> = BTreeMap::new();
    for path in &report.unhashed {
        let tries = runtime.unhashed_tries.entry(path.clone()).or_insert(0);
        *tries = tries.saturating_add(1);
        let after = if urgent {
            UNHASHED_RETRY
        } else {
            unhashed_retry_after(*tries)
        };
        retries.entry(after).or_default().push(path.clone());
    }
    retries
}

/// The pause before the next try of a path found changing on `tries` tries in a row.
fn unhashed_retry_after(tries: u32) -> Duration {
    let doublings = tries.saturating_sub(1).min(16);
    (UNHASHED_RETRY * 2u32.pow(doublings)).min(MAX_UNHASHED_RETRY)
}

/// One scope covering every queued one.
fn merge_scopes(scopes: Vec<ScanScope>) -> ScanScope {
    let mut paths = BTreeSet::new();
    for scope in scopes {
        match scope {
            ScanScope::Full => return ScanScope::Full,
            ScanScope::Paths(list) => paths.extend(list),
        }
    }
    ScanScope::Paths(paths.into_iter().collect())
}

struct KnownDiff {
    next: KnownMap,
    changed: Vec<(NfcPath, CachedHash)>,
    removed: Vec<NfcPath>,
}

/// Computes the updated hash cache and store diff for `report`; `None` when nothing changed.
fn diff_known(known: &KnownMap, report: &ScanReport) -> Option<KnownDiff> {
    let hashed: BTreeMap<&NfcPath, &KnownFile> = report
        .hashed
        .iter()
        .map(|(path, file)| (path, file))
        .collect();
    let removed: Vec<NfcPath> = known
        .keys()
        .filter(|path| report.result.covers(path) && !hashed.contains_key(path))
        .cloned()
        .collect();
    let changed: Vec<(NfcPath, CachedHash)> = report
        .hashed
        .iter()
        .filter(|(path, file)| known.get(path) != Some(file))
        .map(|(path, file)| (path.clone(), CachedHash::from(*file)))
        .collect();
    if removed.is_empty() && changed.is_empty() {
        return None;
    }
    let mut next = (**known).clone();
    for path in &removed {
        next.remove(path);
    }
    for (path, file) in &report.hashed {
        next.insert(path.clone(), *file);
    }
    Some(KnownDiff {
        next: Arc::new(next),
        changed,
        removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhashed_retries_back_off_to_the_cap() {
        let pauses: Vec<u64> = (1..=11)
            .map(|tries| unhashed_retry_after(tries).as_secs())
            .collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        assert_eq!(unhashed_retry_after(u32::MAX), MAX_UNHASHED_RETRY);
    }
}
