// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening a folder: binding its directory to it, then restoring its planner.
//!
//! A folder is bound to its directory by `.syncroh/identity` (`storage/identity.rs`), which
//! names the folder and this device's index store. The marker and the identity are made only
//! for a folder with no saved state, where a fresh full scan can only add files. A folder with
//! saved state opens only where the identity matches; elsewhere (an empty directory with a
//! marker someone made, another folder's directory, a bare mount point) it stays paused,
//! because its saved index would read every missing file as deleted.
//!
//! Storage recovers the trash and cleans old temp files when it opens the directory, before
//! the identity is checked; both only finish or tidy that directory's own metadata.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use syncroh_core::guard::GuardState;
use syncroh_core::planner::{
    COMPACT_MIN_RECORDS, Command, Event, PauseReason, Planner, PlannerConfig, PlannerState,
    ScanScope,
};
use tracing::info;

use super::folder::FolderRuntime;
use super::run::Engine;
use super::scans::CachedHash;
use super::{FolderBinding, NodeError};
use crate::config::FolderConfig;
use crate::scan::{IgnoreRules, KnownFile};
use crate::storage::{FolderHandle, FolderSettings, LocalFs, Storage, StorageError};
use crate::store::StoreId;
use crate::text::{error_chain, hex};
use crate::transport::blocking;

/// Why a folder did not start.
pub(super) enum Opened {
    Paused(PauseReason),
    /// `.syncroh/identity` is missing or names another folder or index store.
    IdentityMismatch,
    Failed(String),
}

impl Opened {
    pub(super) fn failed(error: &(dyn std::error::Error + 'static)) -> Opened {
        Opened::Failed(error_chain(error))
    }
}

/// The contents of `.syncroh/identity` for `folder` in the store `store`.
fn folder_identity(folder: &str, store: &StoreId) -> Vec<u8> {
    format!(
        "syncroh folder identity 1\nfolder {folder}\nstore {}\n",
        hex(store)
    )
    .into_bytes()
}

/// What opening a folder's directory needs, moved to a blocking thread.
struct Binding {
    root: PathBuf,
    settings: FolderSettings,
    has_state: bool,
    identity: Vec<u8>,
}

enum Bound {
    Open {
        handle: FolderHandle,
        canonical: PathBuf,
    },
    IdentityMismatch,
    /// The directory is inside another running folder's, or contains it.
    Nested {
        canonical: PathBuf,
        other: String,
    },
}

impl Binding {
    /// Checks the canonical path against the running folders' (`others`), makes the marker
    /// and identity for a folder without saved state, opens the directory, and checks the
    /// identity of a folder with saved state.
    fn open(self, others: &[(String, PathBuf)]) -> Result<Bound, StorageError> {
        let canonical = canonical_root(&self.root)?;
        if let Some((other, _)) = others
            .iter()
            .find(|(_, path)| path.starts_with(&canonical) || canonical.starts_with(path))
        {
            return Ok(Bound::Nested {
                canonical,
                other: other.clone(),
            });
        }
        if !self.has_state {
            LocalFs::create_marker(&self.root)?;
        }
        let handle = LocalFs::new().open_folder(&self.root, self.settings)?;
        if self.has_state {
            if handle.read_identity()?.as_deref() != Some(self.identity.as_slice()) {
                return Ok(Bound::IdentityMismatch);
            }
        } else {
            handle.write_identity(&self.identity)?;
        }
        Ok(Bound::Open { handle, canonical })
    }
}

/// The folder root with symlinks resolved; a missing root is a missing marker.
fn canonical_root(root: &Path) -> Result<PathBuf, StorageError> {
    std::fs::canonicalize(root).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            StorageError::MarkerMissing {
                root: root.to_owned(),
            }
        } else {
            StorageError::Io {
                op: "resolve folder path",
                path: root.display().to_string(),
                source,
            }
        }
    })
}

impl Engine {
    /// Binds and opens the folder's directory and restores its planner; the commands are the
    /// planner's first.
    pub(super) async fn open_folder(
        &mut self,
        config: &FolderConfig,
        runtime: &mut FolderRuntime,
    ) -> Result<Vec<Command>, Opened> {
        let rules = IgnoreRules::new(&config.ignore).map_err(|error| Opened::failed(&error))?;
        let (store, id) = (self.store.clone(), config.id.clone());
        let me = self.me;
        let saved = blocking(move || {
            let known = store.load_known::<CachedHash>(&id)?;
            let stale = store.folder_state_is_stale(&id)?;
            let mut state = store.load_folder_state(&id)?;
            // A state saved before the planner tracked its history (M2 decision 2) gets it
            // from the stored batches.
            if let Some(state) = state.as_mut()
                && state.sources.is_empty()
                && !state.entries.is_empty()
            {
                let history = store.folder_history(&id, &me)?;
                state.bases = history.bases;
                state.own_records = history.own_records;
                state.sources = history.sources;
            }
            Ok::<_, crate::store::StoreError>((known, stale, state, store.epoch()?))
        })
        .await
        .map_err(|error| Opened::failed(&error))?;
        let others: Vec<(String, PathBuf)> = self
            .folders
            .iter()
            .filter(|(other, _)| **other != config.id)
            .filter_map(|(other, runtime)| Some((other.clone(), runtime.canonical.clone()?)))
            .collect();
        let binding = Binding {
            root: config.path.clone(),
            settings: settings_of(config),
            has_state: saved.2.is_some(),
            identity: folder_identity(&config.id, &self.store.store_id()),
        };
        let bound = blocking(move || binding.open(&others))
            .await
            .map_err(|error| match error {
                StorageError::MarkerMissing { .. } => Opened::Paused(PauseReason::MarkerMissing),
                other => Opened::failed(&other),
            })?;
        let (handle, canonical) = match bound {
            Bound::Open { handle, canonical } => (handle, canonical),
            Bound::IdentityMismatch => return Err(Opened::IdentityMismatch),
            Bound::Nested { canonical, other } => {
                return Err(Opened::Failed(format!(
                    "{} is inside folder {other:?} or contains it; nested folders are refused",
                    canonical.display()
                )));
            }
        };
        let (known, stale, state, epoch) = saved;
        let planner_config = PlannerConfig {
            folder: config.id.clone(),
            cluster_id: self.transport.cluster_id(),
            epoch,
            target: handle.target(),
            guard: config.delete_guard,
            mtime_tolerance_ns: config.mtime_tolerance_ns(),
            is_ignored: rules.matcher(),
            compact_min_records: COMPACT_MIN_RECORDS,
        };
        let key = self.key.clone();
        let (planner, commands) = match state {
            Some(saved) if stale => {
                info!(
                    folder = config.id,
                    "saved state is from another epoch; resetting the index"
                );
                // An empty index that keeps the clone stop and the cloned authors: a stopped
                // folder stays stopped (the reset is then ignored), and refused authors stay
                // refused until the spec changes, as across any restart. The guard's window,
                // held deletes, refused batches, copy waits, out-of-sync records, uncommitted
                // sequences and the tracked history go with the index they belong to.
                let kept = PlannerState {
                    epoch,
                    next_seq: 1,
                    progress: Vec::new(),
                    entries: Vec::new(),
                    unsent: Vec::new(),
                    pending: Vec::new(),
                    resyncing: false,
                    issued: Vec::new(),
                    cloned_identity: saved.cloned_identity,
                    cloned_authors: saved.cloned_authors,
                    guard: GuardState::default(),
                    held_local_deletes: Vec::new(),
                    resync_paths: Vec::new(),
                    refused_batches: Vec::new(),
                    copy_waits: Vec::new(),
                    out_of_sync: Vec::new(),
                    uncommitted: Vec::new(),
                    bases: Vec::new(),
                    own_records: Vec::new(),
                    sources: Vec::new(),
                };
                let (planner, restored) = Planner::restore(planner_config, key, &self.spec, kept);
                let paused: Vec<Command> = restored
                    .into_iter()
                    .filter(|command| matches!(command, Command::PauseFolder(_)))
                    .collect();
                if paused.is_empty() {
                    self.pending
                        .push_back((config.id.clone(), Event::IndexReset { epoch }));
                }
                (planner, paused)
            }
            Some(state) => Planner::restore(planner_config, key, &self.spec, state),
            None => {
                let planner = Planner::new(planner_config, key, &self.spec);
                (planner, vec![Command::Rescan(ScanScope::Full)])
            }
        };
        runtime.known = Arc::new(
            known
                .into_iter()
                .map(|(path, cached)| (path, KnownFile::from(cached)))
                .collect(),
        );
        runtime.handle = Some(handle);
        runtime.canonical = Some(canonical);
        runtime.rules = Some(rules);
        runtime.planner = Some(planner);
        Ok(commands)
    }
}

impl Engine {
    /// A folder stopped by [`Opened::IdentityMismatch`], with its path and the identity file
    /// found there, for `syncroh folder rebind` to show before it asks.
    pub(super) async fn folder_binding(&self, id: &str) -> Result<FolderBinding, NodeError> {
        let config = self.mismatched(id)?;
        let (root, settings) = (config.path.clone(), settings_of(&config));
        let found = blocking(move || {
            LocalFs::new()
                .open_folder(&root, settings)
                .and_then(|handle| handle.read_identity())
        })
        .await?;
        Ok(FolderBinding {
            path: config.path,
            found,
        })
    }

    /// Binds a folder stopped by an identity mismatch to the directory at its path, then
    /// starts it with its saved state: files missing there count as deleted, under the delete
    /// guard.
    pub(super) async fn rebind_folder(&mut self, id: &str) -> Result<(), NodeError> {
        let config = self.mismatched(id)?;
        let (root, settings) = (config.path.clone(), settings_of(&config));
        let identity = folder_identity(id, &self.store.store_id());
        blocking(move || {
            LocalFs::new()
                .open_folder(&root, settings)
                .and_then(|handle| handle.write_identity(&identity))
        })
        .await?;
        info!(folder = id, path = %config.path.display(), "folder rebound to its directory");
        self.retire_folder(id, Some(config)).await;
        Ok(())
    }

    fn mismatched(&self, id: &str) -> Result<FolderConfig, NodeError> {
        let runtime = self
            .folders
            .get(id)
            .ok_or_else(|| NodeError::NoFolder(id.to_owned()))?;
        if !runtime.identity_mismatch || runtime.retiring.is_some() {
            return Err(NodeError::NotMismatched(id.to_owned()));
        }
        Ok(runtime.config.clone())
    }
}

fn settings_of(config: &FolderConfig) -> FolderSettings {
    FolderSettings {
        mtime_tolerance_ns: config.mtime_tolerance_ns(),
    }
}
