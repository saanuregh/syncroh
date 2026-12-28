// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Calls from the [`super::Node`] handle, answered by the event loop: status, index lookups,
//! config reloads, applied specs, guard confirmations, overrides, folder rebinds, trash, sync
//! and stop.

use std::collections::BTreeMap;

use iroh::EndpointAddr;
use syncroh_core::index::IndexEntry;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{Event, ScanScope};
use syncroh_core::spec::EffectiveSpec;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use super::run::{Engine, Internal, RescanKind, now};
use super::{FolderBinding, NodeError, NodeStatus, PeerStatus, ReloadOutcome, SyncReport};
use crate::config::{Config, FolderConfig};
use crate::storage::{FolderHandle, TrashEntry, TrashId};
use crate::transport::{ClusterIdentity, blocking};

/// Calls from the [`super::Node`] handle.
pub(super) enum Control {
    SyncOnce(oneshot::Sender<Result<SyncReport, NodeError>>),
    Status(oneshot::Sender<NodeStatus>),
    Entry(String, NfcPath, oneshot::Sender<Option<IndexEntry>>),
    Reload(Box<Config>, oneshot::Sender<ReloadOutcome>),
    SpecApplied(Box<EffectiveSpec>),
    /// `GuardConfirmed` or `GuardRejected` for a folder's held deletes.
    GuardDecision(String, Event, oneshot::Sender<Result<(), NodeError>>),
    /// `folder override` on a send-only device.
    Override(String, oneshot::Sender<Result<(), NodeError>>),
    ListTrash(String, oneshot::Sender<Result<Vec<TrashEntry>, NodeError>>),
    RestoreTrash(String, TrashId, oneshot::Sender<Result<NfcPath, NodeError>>),
    Conflicts(oneshot::Sender<Vec<(String, NfcPath)>>),
    Binding(String, oneshot::Sender<Result<FolderBinding, NodeError>>),
    Rebind(String, oneshot::Sender<Result<(), NodeError>>),
    /// A join pinned this cluster, in the config and the transport; dial the inviter to be
    /// enrolled.
    Joined(ClusterIdentity, Box<EndpointAddr>),
    SetPaused(bool, oneshot::Sender<Result<(), NodeError>>),
    Stop(oneshot::Sender<()>),
}

impl Engine {
    pub(super) async fn on_control(&mut self, message: Control, accept: &JoinHandle<()>) {
        match message {
            Control::SyncOnce(reply) if self.paused => {
                let _ = reply.send(Err(NodeError::Paused));
            }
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
            Control::GuardDecision(folder, decision, reply) => {
                let result = match self.folders.get_mut(&folder) {
                    Some(runtime) if runtime.planner.is_some() => {
                        runtime.clear_guard_pause();
                        self.pending.push_back((folder, decision));
                        Ok(())
                    }
                    _ => Err(self.not_running(folder)),
                };
                let _ = reply.send(result);
            }
            Control::Override(folder, reply) => {
                let send_only = self
                    .spec
                    .folders
                    .get(&folder)
                    .is_some_and(|spec| spec.send_only.contains(&self.me));
                let result = match self.folders.get(&folder) {
                    Some(runtime) if runtime.planner.is_some() && send_only => {
                        self.pending.push_back((folder, Event::Override));
                        Ok(())
                    }
                    Some(runtime) if runtime.planner.is_some() => {
                        Err(NodeError::NotSendOnly(folder))
                    }
                    _ => Err(self.not_running(folder)),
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
                    let _ = reply.send(Err(self.not_running(folder)));
                }
            },
            Control::RestoreTrash(folder, id, reply) => self.restore_trash(folder, id, reply),
            Control::Conflicts(reply) => {
                let copies = self
                    .folders
                    .iter()
                    .filter_map(|(id, runtime)| Some((id, runtime.planner.as_ref()?)))
                    .flat_map(|(id, planner)| {
                        planner
                            .content_paths()
                            .filter(|(_, path)| is_conflict_copy(path))
                            .map(|(_, path)| (id.clone(), path.clone()))
                    })
                    .collect();
                let _ = reply.send(copies);
            }
            Control::Binding(folder, reply) => {
                let _ = reply.send(self.folder_binding(&folder).await);
            }
            Control::Rebind(folder, reply) => {
                let _ = reply.send(self.rebind_folder(&folder).await);
            }
            Control::Joined(cluster, inviter) => self.joined(cluster, *inviter),
            Control::SetPaused(paused, reply) => {
                let _ = reply.send(self.set_paused(paused).await);
            }
            Control::Stop(reply) => self.begin_stop(Some(reply), accept),
        }
    }

    /// Takes in what a join wrote to the config, so a reload finds nothing to restart for,
    /// and dials the inviter (and every other fixed address) until the device is enrolled.
    fn joined(&mut self, cluster: ClusterIdentity, inviter: EndpointAddr) {
        self.config.cluster_root = Some(cluster.root);
        self.config.cluster_id = (cluster.id != cluster.root).then_some(cluster.id);
        if let Some(recorded) = crate::pairing::recorded_inviter_address(&inviter) {
            let addresses = &mut self.config.network.addresses;
            addresses.retain(|addr| addr.id != inviter.id);
            addresses.push(recorded);
            // As the file lists them: by EndpointId, the lowercase hex keys of one table.
            addresses.sort_by_key(|addr| *addr.id.as_bytes());
        }
        info!(root = %cluster.root, "joined a cluster; dialing the inviter to be enrolled");
        self.events.cluster();
        if !self.enrolled {
            self.stop_enroll_dials();
            self.enroll_dials = self.spawn_enroll_dials();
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
            let _ = reply.send(Err(self.not_running(folder)));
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
                let members = self.peers.reachable_members(&self.spec, id, &self.me);
                runtime.status(&members)
            })
            .collect();
        NodeStatus {
            device: self.me,
            enrolled: self.enrolled,
            paused: self.paused,
            endpoint_id: self.transport.endpoint().id(),
            key_backend: self.backend,
            peers,
            folders,
            log_heads: self.transport.peer_heads(),
        }
    }

    /// Applies a re-read config: folders added, removed, restarted or with new ignore rules.
    async fn reload(&mut self, config: Config) -> ReloadOutcome {
        let mut outcome = ReloadOutcome::default();
        if config.device.key_file != self.config.device.key_file {
            outcome.needs_restart.push("device.key_file");
        }
        if config.device.key_backend != self.config.device.key_backend {
            outcome.needs_restart.push("device.key_backend");
        }
        if config.cluster_root != self.config.cluster_root {
            outcome.needs_restart.push("cluster.root");
        }
        if config.cluster_id != self.config.cluster_id {
            outcome.needs_restart.push("cluster.id");
        }
        if config.network != self.config.network {
            outcome.needs_restart.push("network");
        }
        if config.ui != self.config.ui {
            outcome.needs_restart.push("ui");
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
            cluster_id: self.config.cluster_id,
            network: self.config.network.clone(),
            folders: config.folders,
            ui: self.config.ui.clone(),
        };
        self.dial_missing();
        outcome
    }

    /// The daily upkeep of every open folder: trash past its days, and `.syncroh/tmp`
    /// entries unchanged for a day (fetches given up on, steps that never finished).
    pub(super) fn daily_cleanup(&self) {
        for (id, runtime) in &self.folders {
            let Some(handle) = runtime.handle.clone() else {
                continue;
            };
            let (id, keep_days) = (id.clone(), runtime.config.trash_days);
            tokio::spawn(async move {
                let now_s = now().as_secs();
                let (purged, cleaned) = blocking(move || {
                    (
                        handle.purge_trash(now_s, keep_days),
                        handle.clean_temp(now_s),
                    )
                })
                .await;
                match purged {
                    Ok(outcome) => {
                        for (entry, error) in outcome.failed {
                            warn!(folder = id, %entry, %error, "could not purge a trash entry");
                        }
                    }
                    Err(error) => warn!(folder = id, %error, "trash purge failed"),
                }
                if let Err(error) = cleaned {
                    warn!(folder = id, %error, "cleaning .syncroh/tmp failed");
                }
            });
        }
    }
}

/// Whether a file name has the conflict-copy infix that `syncroh_core::conflict::
/// conflict_copy_name` writes (decision 58): `.syncroh-conflict-YYYYMMDD-HHMMSS-` then 8 hex
/// digits of the device, `-`, and 8 hex digits of the content. Core has no parser for that
/// name, so this matcher must change with it.
pub(super) fn is_conflict_copy(path: &NfcPath) -> bool {
    const INFIX: &str = ".syncroh-conflict-";
    let name = path.file_name();
    name.match_indices(INFIX).any(|(at, _)| {
        let rest = &name.as_bytes()[at + INFIX.len()..];
        let shape = b"dddddddd-dddddd-xxxxxxxx-xxxxxxxx";
        rest.len() >= shape.len()
            && shape.iter().zip(rest).all(|(want, got)| match want {
                b'd' => got.is_ascii_digit(),
                b'x' => got.is_ascii_hexdigit() && !got.is_ascii_uppercase(),
                other => other == got,
            })
            && (rest.len() == shape.len() || rest[shape.len()] == b'.')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_copy_names_match_core() {
        use syncroh_core::conflict::conflict_copy_name;
        use syncroh_core::index::{DeviceShort, FileRecord, Kind, VersionVector};
        let record = FileRecord {
            path: NfcPath::parse("docs/report.final.txt").unwrap(),
            kind: Kind::File,
            deleted: false,
            size: 3,
            mtime_ns: 1_700_000_000_000_000_000,
            exec: false,
            symlink_target: None,
            content: Some([7; 32]),
            version: VersionVector::default(),
            content_version: VersionVector::default(),
            mode_version: VersionVector::default(),
            modified_by: DeviceShort(0xdead_beef_0000_0001),
            sequence: 1,
        };
        assert!(is_conflict_copy(&conflict_copy_name(&record)));
        let no_extension = FileRecord {
            path: NfcPath::parse("Makefile").unwrap(),
            ..record.clone()
        };
        assert!(is_conflict_copy(&conflict_copy_name(&no_extension)));
        for plain in [
            "docs/report.txt",
            "a.syncroh-conflict-2024.txt",
            "a.syncroh-conflict-20240101-000000-DEADBEEF-07070707.txt",
            "a.syncroh-conflict-20240101-000000-deadbeef-07070707x",
        ] {
            assert!(
                !is_conflict_copy(&NfcPath::parse(plain).unwrap()),
                "{plain}"
            );
        }
    }
}
