// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Change detection (decision 17): filesystem events debounced for about a second become scan
//! requests for the changed paths; a full scan is requested every hour and whenever the
//! watcher reports lost events.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use notify::{EventKindMask, RecommendedWatcher, RecursiveMode};
use notify_debouncer_full::{Config, DebounceEventResult, Debouncer, NoCache, new_debouncer_opt};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::ScanScope;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

/// More changed paths than this in one batch become one full scan.
const MAX_PATHS_PER_BATCH: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchSettings {
    /// Whether folders are watched. Without a watcher (iOS) changes are seen by the full scans
    /// at start, every `full_rescan_every` and on `Node::sync_once`.
    pub watcher: bool,
    pub debounce: Duration,
    pub full_rescan_every: Duration,
}

impl Default for WatchSettings {
    fn default() -> WatchSettings {
        WatchSettings {
            watcher: true,
            debounce: Duration::from_secs(1),
            full_rescan_every: Duration::from_secs(60 * 60),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("watching {root}")]
pub struct WatchError {
    pub root: PathBuf,
    #[source]
    source: notify::Error,
}

/// Watches one folder until dropped.
pub struct FolderWatcher {
    _debouncer: Debouncer<RecommendedWatcher, NoCache>,
    rescans: JoinHandle<()>,
}

impl Drop for FolderWatcher {
    fn drop(&mut self) {
        self.rescans.abort();
    }
}

impl FolderWatcher {
    /// Starts watching `root`; the receiver yields what to scan. The first hourly full scan
    /// comes one period after the start: the caller scans in full once when it starts.
    /// Must run inside a tokio runtime.
    pub fn start(
        root: &Path,
        settings: WatchSettings,
    ) -> Result<(FolderWatcher, mpsc::UnboundedReceiver<ScanScope>), WatchError> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let roots: Vec<PathBuf> = std::iter::once(root.to_owned())
            .chain(root.canonicalize().ok())
            .collect();
        let events = sender.clone();
        let handler = move |result: DebounceEventResult| {
            let scope = match result {
                Ok(batch) => scope_for(&roots, &batch),
                Err(_) => Some(ScanScope::Full),
            };
            if let Some(scope) = scope {
                let _ = events.send(scope);
            }
        };
        let error = |source| WatchError {
            root: root.to_owned(),
            source,
        };
        // Symlinks are never followed (decision 18). Replacing the backend config replaces its
        // event mask too, so the debouncer's default mask is set again. No file-id cache: it
        // walks the tree following symlinks, and scans by path do not need rename pairing.
        let notify_config = notify::Config::default()
            .with_follow_symlinks(false)
            .with_event_kinds(EventKindMask::CORE);
        let config = Config::default()
            .with_timeout(settings.debounce)
            .with_notify_config(notify_config);
        let mut debouncer =
            new_debouncer_opt::<_, RecommendedWatcher, NoCache>(config, handler, NoCache)
                .map_err(error)?;
        debouncer
            .watch(root, RecursiveMode::Recursive)
            .map_err(error)?;
        let every = settings.full_rescan_every;
        let rescans = tokio::spawn(async move {
            let mut interval = tokio::time::interval_at(Instant::now() + every, every);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                if sender.send(ScanScope::Full).is_err() {
                    break;
                }
            }
        });
        let watcher = FolderWatcher {
            _debouncer: debouncer,
            rescans,
        };
        Ok((watcher, receiver))
    }
}

/// The paths a batch of events touched, or a full scan when events were lost, the root itself
/// changed, or the batch is large.
fn scope_for(
    roots: &[PathBuf],
    batch: &[notify_debouncer_full::DebouncedEvent],
) -> Option<ScanScope> {
    let mut paths = BTreeSet::new();
    for event in batch {
        if event.need_rescan() {
            return Some(ScanScope::Full);
        }
        for path in &event.paths {
            let Some(relative) = roots.iter().find_map(|root| path.strip_prefix(root).ok()) else {
                continue;
            };
            match nearest_valid(relative) {
                Watched::Path(path) => {
                    paths.insert(path);
                }
                Watched::Metadata => {}
                Watched::Root => return Some(ScanScope::Full),
            }
        }
    }
    if paths.len() > MAX_PATHS_PER_BATCH {
        return Some(ScanScope::Full);
    }
    (!paths.is_empty()).then(|| ScanScope::Paths(paths.into_iter().collect()))
}

enum Watched {
    Path(NfcPath),
    /// Inside `.syncroh`, which storage itself writes.
    Metadata,
    Root,
}

/// The longest leading part of `relative` that is a valid folder path; scanning it covers the
/// change even when the changed name itself is invalid.
fn nearest_valid(relative: &Path) -> Watched {
    let mut valid: Option<NfcPath> = None;
    for (index, component) in relative.components().enumerate() {
        let Component::Normal(name) = component else {
            break;
        };
        if index == 0 && name == ".syncroh" {
            // The marker itself going away must reach a scan, which reports it missing.
            return if relative.components().count() == 1 {
                Watched::Root
            } else {
                Watched::Metadata
            };
        }
        let Some(name) = name.to_str() else {
            break;
        };
        let joined = match &valid {
            Some(parent) => format!("{parent}/{name}"),
            None => name.to_owned(),
        };
        match NfcPath::normalize(&joined) {
            Ok(path) => valid = Some(path),
            Err(_) => break,
        }
    }
    valid.map_or(Watched::Root, Watched::Path)
}
