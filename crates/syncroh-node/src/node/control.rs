// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Calls from the [`super::Node`] handle, answered by the event loop: status, index lookups,
//! config reloads, applied specs, guard confirmations, trash, sync and stop.

use std::collections::BTreeMap;

use syncroh_core::index::IndexEntry;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{Event, ScanScope};
use syncroh_core::spec::EffectiveSpec;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::warn;

use super::run::{Engine, Internal, RescanKind, now};
use super::{NodeError, NodeStatus, PeerStatus, ReloadOutcome, SyncReport};
use crate::config::{Config, FolderConfig};
use crate::storage::{FolderHandle, TrashEntry, TrashId};
use crate::transport::blocking;

/// Calls from the [`super::Node`] handle.
pub(super) enum Control {
    SyncOnce(oneshot::Sender<SyncReport>),
    Status(oneshot::Sender<NodeStatus>),
    Entry(String, NfcPath, oneshot::Sender<Option<IndexEntry>>),
    Reload(Box<Config>, oneshot::Sender<ReloadOutcome>),
    SpecApplied(Box<EffectiveSpec>),
    Resume(String, oneshot::Sender<Result<(), NodeError>>),
    ListTrash(String, oneshot::Sender<Result<Vec<TrashEntry>, NodeError>>),
    RestoreTrash(String, TrashId, oneshot::Sender<Result<NfcPath, NodeError>>),
    Stop(oneshot::Sender<()>),
}

impl Engine {
    pub(super) async fn on_control(&mut self, message: Control, accept: &JoinHandle<()>) {
        match message {
            Control::SyncOnce(reply) => self.add_sync_waiter(reply),
            Control::Status(reply) => {
                let _ = reply.send(self.status());
            }
            Control::Entry(folder, path, reply) => {
                let entry = self
                    .folders
                    .get(&folder)
                    .and_then(|runtime| runtime.planner.as_ref())
                    .and_then(|planner| planner.entry(&path).cloned());
                let _ = reply.send(entry);
            }
            Control::Reload(config, reply) => {
                let outcome = self.reload(*config).await;
                let _ = reply.send(outcome);
            }
            Control::SpecApplied(spec) => self.spec_changed(*spec).await,
            Control::Resume(folder, reply) => {
                let result = match self.folders.get_mut(&folder) {
                    Some(runtime) if runtime.planner.is_some() => {
                        runtime.clear_guard_pause();
                        self.pending.push_back((folder, Event::GuardConfirmed));
                        Ok(())
                    }
                    _ => Err(NodeError::NoFolder(folder)),
                };
                let _ = reply.send(result);
            }
            Control::ListTrash(folder, reply) => match self.handle_of(&folder) {
                Some(handle) => {
                    tokio::spawn(async move {
                        let listed = blocking(move || handle.list_trash()).await;
                        let _ = reply.send(listed.map_err(NodeError::from));
                    });
                }
                None => {
                    let _ = reply.send(Err(NodeError::NoFolder(folder)));
                }
            },
            Control::RestoreTrash(folder, id, reply) => self.restore_trash(folder, id, reply),
            Control::Stop(reply) => self.begin_stop(Some(reply), accept),
        }
    }

    fn handle_of(&self, folder: &str) -> Option<FolderHandle> {
        self.folders.get(folder)?.handle.clone()
    }

    fn restore_trash(
        &mut self,
        folder: String,
        id: TrashId,
        reply: oneshot::Sender<Result<NfcPath, NodeError>>,
    ) {
        let (Some(handle), Some(generation)) = (
            self.handle_of(&folder),
            self.folders.get(&folder).map(|runtime| runtime.generation),
        ) else {
            let _ = reply.send(Err(NodeError::NoFolder(folder)));
            return;
        };
        let internal = self.internal.clone();
        tokio::spawn(async move {
            let restored = blocking(move || handle.restore(&id)).await;
            if let Ok(path) = &restored {
                let _ = internal.send(Internal::Rescan {
                    folder,
                    generation,
                    scope: ScanScope::Paths(vec![path.clone()]),
                    kind: RescanKind::Restored,
                });
            }
            let _ = reply.send(restored.map_err(NodeError::from));
        });
    }

    fn status(&self) -> NodeStatus {
        let peers = self
            .peers
            .connected()
            .map(|device| PeerStatus {
                device,
                name: self
                    .spec
                    .devices
                    .get(&device)
                    .map(|entry| entry.name.clone())
                    .unwrap_or_default(),
            })
            .collect();
        let folders = self
            .folders
            .iter()
            .map(|(id, runtime)| {
                let reachable = self.peers.connected_members(&self.spec, id, &self.me);
                runtime.status(!reachable.is_empty())
            })
            .collect();
        NodeStatus {
            device: self.me,
            enrolled: self.enrolled,
            endpoint_id: self.transport.endpoint().id(),
            key_backend: self.backend,
            peers,
            folders,
        }
    }

    /// Applies a re-read config: folders added, removed, restarted or with new ignore rules.
    async fn reload(&mut self, config: Config) -> ReloadOutcome {
        let mut outcome = ReloadOutcome::default();
        if config.device.key_file != self.config.device.key_file {
            outcome.needs_restart.push("device.key_file");
        }
        if config.cluster_root != self.config.cluster_root {
            outcome.needs_restart.push("cluster.root");
        }
        if config.network != self.config.network {
            outcome.needs_restart.push("network");
        }
        let old: BTreeMap<String, FolderConfig> = self
            .config
            .folders
            .iter()
            .map(|folder| (folder.id.clone(), folder.clone()))
            .collect();
        let new: BTreeMap<String, FolderConfig> = config
            .folders
            .iter()
            .map(|folder| (folder.id.clone(), folder.clone()))
            .collect();
        // Before enrollment no folder runs; the new list takes effect when enrolled.
        let running = self.enrolled;
        for id in old.keys().filter(|id| !new.contains_key(*id)) {
            if running {
                self.retire_folder(id, None).await;
            }
            outcome.removed.push(id.clone());
        }
        for (id, folder) in &new {
            match old.get(id) {
                None => {
                    if running {
                        self.retire_folder(id, Some(folder.clone())).await;
                    }
                    outcome.added.push(id.clone());
                }
                Some(before) if before == folder => {}
                Some(before) => {
                    let only_ignore = FolderConfig {
                        ignore: folder.ignore.clone(),
                        trash_days: folder.trash_days,
                        ..before.clone()
                    } == *folder;
                    if !running {
                        outcome.restarted.push(id.clone());
                    } else if only_ignore && self.update_in_place(folder.clone()) {
                        if before.ignore != folder.ignore {
                            outcome.ignore_changed.push(id.clone());
                        }
                    } else {
                        self.retire_folder(id, Some(folder.clone())).await;
                        outcome.restarted.push(id.clone());
                    }
                }
            }
        }
        self.config = Config {
            device: self.config.device.clone(),
            cluster_root: self.config.cluster_root,
            network: self.config.network.clone(),
            folders: config.folders,
        };
        self.dial_missing();
        outcome
    }

    pub(super) fn purge_trash(&self) {
        for (id, runtime) in &self.folders {
            let Some(handle) = runtime.handle.clone() else {
                continue;
            };
            let (id, keep_days) = (id.clone(), runtime.config.trash_days);
            tokio::spawn(async move {
                let now_s = now().as_secs();
                match blocking(move || handle.purge_trash(now_s, keep_days)).await {
                    Ok(outcome) => {
                        for (entry, error) in outcome.failed {
                            warn!(folder = id, %entry, %error, "could not purge a trash entry");
                        }
                    }
                    Err(error) => warn!(folder = id, %error, "trash purge failed"),
                }
            });
        }
    }
}
