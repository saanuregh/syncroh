// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What each API command does with the [`Node`]. Commands that change cluster relations
//! (`device remove`, `folder share`, `admin demote`) edit the head's spec and apply it, as
//! `cluster apply` would (decision 20); `admin promote` is composed by the CLI from
//! `cluster export`, `PrepareAdminApply` and `ClusterApply`, since it needs the root, and
//! `root rotate` likewise from `PrepareRootRotate` and `RootRotate`, and `cluster snapshot`
//! from `PrepareSnapshot` and `Snapshot`. A change that needs more admins' approvals than this
//! device's becomes a proposal (`proposals.rs`).

use std::collections::BTreeMap;

use syncroh_core::guard::DeleteSource;
use syncroh_core::index::Kind;
use syncroh_core::log::{Entry, Log, LogError};
use syncroh_core::planner::PauseReason;
use syncroh_core::spec::{ClusterSpec, FolderEntry};

use super::{
    ApiError, ClusterStatusReply, Command, ConflictRow, DeviceHeadRow, DeviceKey, DeviceRow,
    FolderRow, MemberHeard, PAGE_BYTES, PathSample, ReloadSummary, Reply, StatusReply, TrashRow,
    fingerprint_text,
};
use crate::config::FolderConfig;
use crate::node::{Detail, FolderState, Node, NodeError, NodeStatus, ReloadOutcome};
use crate::storage::{TrashId, TrashReason};
use crate::text::hex;

pub(super) type Answer = Result<Reply, ApiError>;

pub(super) fn failed(error: impl std::error::Error + 'static) -> ApiError {
    ApiError::from_error(&error)
}

pub(super) async fn handle(node: &Node, command: Command) -> Answer {
    match command {
        Command::Status => status(node).await,
        Command::DeviceKey => Ok(Reply::DeviceKey(device_key(node))),
        Command::DeviceList => device_list(node).await,
        Command::DeviceRemove { name } => device_remove(node, &name).await,
        Command::FolderAdd { id, path, ignore } => {
            if !path.is_absolute() {
                return Err(ApiError::new(format!(
                    "folder path {} is not absolute",
                    path.display()
                )));
            }
            let mut folder = FolderConfig::new(id, path);
            folder.ignore = ignore;
            reloaded(node.add_folder(folder).await)
        }
        Command::FolderList => Ok(Reply::Folders(folder_rows(node).await?)),
        Command::FolderRemove { id } => reloaded(node.remove_folder(&id).await),
        Command::FolderShare { id, devices } => folder_share(node, &id, devices).await,
        Command::FolderBinding { id } => {
            let binding = node.folder_binding(&id).await.map_err(failed)?;
            Ok(Reply::Binding {
                path: binding.path,
                found: binding
                    .found
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
            })
        }
        Command::FolderRebind { id } => {
            node.rebind_folder(&id).await.map_err(failed)?;
            Ok(Reply::Done)
        }
        Command::FolderResume { id } => {
            node.resume_folder(&id).await.map_err(failed)?;
            Ok(Reply::Done)
        }
        Command::FolderReject { id } => {
            node.reject_folder(&id).await.map_err(failed)?;
            Ok(Reply::Done)
        }
        Command::FolderOverride { id } => {
            node.override_folder(&id).await.map_err(failed)?;
            Ok(Reply::Done)
        }
        Command::ClusterExport { at: None } => Ok(Reply::Spec(log(node).await?.head_spec())),
        Command::ClusterExport { at: Some(at) } => log(node)
            .await?
            .spec_at(&at)
            .map(Reply::Spec)
            .ok_or_else(|| ApiError::new(format!("this device's log holds no entry {at}"))),
        Command::PrepareAdminApply { spec } => {
            let plan = node.admin_plan(&spec).await.map_err(failed)?;
            Ok(Reply::AdminPlan {
                head: plan.head,
                root: fingerprint_text(&plan.root),
                certificates: plan.certificates,
                sign_spec_as_root: plan.sign_spec_as_root,
            })
        }
        Command::ClusterApply { spec, root_signed } => apply(node, spec, root_signed).await,
        Command::ProposalList => super::proposals::list(node).await,
        Command::ProposalApprove { id } => super::proposals::approve(node, id).await,
        Command::ClusterStatus => cluster_status(node).await,
        Command::PrepareRootRotate => {
            let plan = node.rotation_plan().await.map_err(failed)?;
            Ok(Reply::RotationPlan {
                head: plan.head,
                root: fingerprint_text(&plan.root),
                cluster_id: fingerprint_text(&plan.cluster_id),
            })
        }
        Command::RootRotate { entry } => {
            let entry = node.apply_rotation(entry).await.map_err(failed)?;
            Ok(Reply::Applied {
                entries: 1,
                head: entry.hash().map_err(failed)?.to_string(),
            })
        }
        Command::AdminDemote { name } => admin_demote(node, &name).await,
        Command::PrepareSnapshot => {
            let plan = node.snapshot_plan().await.map_err(failed)?;
            Ok(Reply::SnapshotPlan {
                entry: plan.entry,
                root: fingerprint_text(&plan.root),
            })
        }
        Command::Snapshot { entry } => {
            let head = entry.hash().map_err(failed)?.to_string();
            let archived = node.apply_snapshot(entry).await.map_err(failed)?;
            Ok(Reply::Snapshotted { head, archived })
        }
        Command::ConflictList { start } => conflict_list(node, start).await,
        Command::TrashList { folder, start } => trash_list(node, &folder, start).await,
        Command::TrashRestore { folder, id } => {
            let id = TrashId::parse(&id)
                .ok_or_else(|| ApiError::new(format!("{id:?} is not a trash entry id")))?;
            let path = node.restore_trash(&folder, id).await.map_err(failed)?;
            Ok(Reply::Restored {
                path: path.to_string(),
            })
        }
        Command::Reload => reloaded(node.reload().await),
        Command::Sync => {
            let report = node.sync_once().await.map_err(failed)?;
            Ok(Reply::Synced {
                still_changing: report
                    .still_changing
                    .into_iter()
                    .map(|(folder, path)| (folder, path.to_string()))
                    .collect(),
            })
        }
        Command::StoreVacuum => Ok(Reply::Vacuumed {
            rows: node.vacuum_store().await.map_err(failed)?,
        }),
    }
}

pub(super) async fn log(node: &Node) -> Result<Log, ApiError> {
    node.log().await.map_err(|error| match error {
        NodeError::Log(LogError::Empty) => ApiError::new(
            "this device holds no membership log yet; an admin must add it to the cluster \
             spec and apply it",
        ),
        other => failed(other),
    })
}

/// The log, or `None` while the device waits for enrollment.
async fn log_if_enrolled(node: &Node) -> Result<Option<Log>, ApiError> {
    match node.log().await {
        Ok(log) => Ok(Some(log)),
        Err(NodeError::Log(LogError::Empty)) => Ok(None),
        Err(other) => Err(failed(other)),
    }
}

async fn node_status(node: &Node) -> Result<NodeStatus, ApiError> {
    node.status().await.map_err(failed)
}

/// From the config the node runs with, so it answers while syncroh.toml is being edited.
fn device_key(node: &Node) -> DeviceKey {
    DeviceKey {
        name: node.device_name().to_owned(),
        fingerprint: fingerprint_text(&node.device()),
        endpoint_id: hex(node.endpoint_id().as_bytes()),
    }
}

async fn status(node: &Node) -> Answer {
    let device = device_key(node);
    let status = node_status(node).await?;
    let log = log_if_enrolled(node).await?;
    let folders = folder_rows_of(node, &status, log.as_ref()).await?;
    Ok(Reply::Status(StatusReply {
        device,
        enrolled: status.enrolled,
        key_backend: status.key_backend.to_string(),
        peers: status.peers.iter().map(|peer| peer.name.clone()).collect(),
        folders,
        admins: log
            .as_ref()
            .map(|log| log.head_spec().admins)
            .unwrap_or_default(),
        cluster_changes_conflict: log.as_ref().is_some_and(|log| log.fork().is_some()),
        root_rotated_to: log
            .as_ref()
            .map(Log::head_root)
            .filter(|root| *root != node.pinned_root())
            .map(|root| fingerprint_text(&root)),
        competing_root_rotations: log.as_ref().is_some_and(Log::competing_rotations),
        pruned_history_conflict: node.history_conflict(),
        log_entries: log.map_or(0, |log| log.entries().count()),
    }))
}

/// One row per running folder, with the other devices the effective spec shares it with, when
/// each last acknowledged it, and the conflict copies its index holds.
async fn folder_rows_of(
    node: &Node,
    status: &NodeStatus,
    log: Option<&Log>,
) -> Result<Vec<FolderRow>, ApiError> {
    let effective = log.map(Log::current_spec);
    let copies = node.conflict_copies().await.map_err(failed)?;
    let mut heard = BTreeMap::new();
    for folder in &status.folders {
        let acks = node.folder_acks(&folder.id).await.map_err(failed)?;
        let acks: BTreeMap<_, _> = acks.iter().map(|ack| (ack.acker, ack.heard_s)).collect();
        heard.insert(folder.id.clone(), acks);
    }
    Ok(status
        .folders
        .iter()
        .map(|folder| {
            let others: Vec<(String, Option<u64>)> = effective
                .as_ref()
                .and_then(|spec| {
                    let members = &spec.folders.get(&folder.id)?.members;
                    let heard = heard.get(&folder.id);
                    Some(
                        members
                            .iter()
                            .filter(|member| **member != status.device)
                            .filter_map(|member| {
                                let device = spec.devices.get(member)?;
                                let at = heard.and_then(|heard| heard.get(member)).copied();
                                Some((device.name.clone(), at))
                            })
                            .collect(),
                    )
                })
                .unwrap_or_default();
            let shared_with = others.iter().map(|(name, _)| name.clone()).collect();
            let acks = others
                .into_iter()
                .map(|(name, heard_s)| MemberHeard { name, heard_s })
                .collect();
            FolderRow {
                id: folder.id.clone(),
                path: folder.path.clone(),
                state: folder_state(&folder.state),
                busy: folder.busy,
                pending_fetches: folder.pending_fetches,
                conflicts: copies.iter().filter(|(id, _)| *id == folder.id).count(),
                not_scanned: folder.not_scanned.len(),
                shared_with,
                held_deletes: path_sample(&folder.held_deletes),
                unsent: path_sample(&folder.unsent),
                waiting_scan: path_sample(&folder.waiting_scan),
                out_of_sync: path_sample(&folder.out_of_sync),
                acks,
            }
        })
        .collect())
}

fn path_sample(detail: &Detail) -> PathSample {
    PathSample {
        count: detail.count,
        sample: detail.sample.iter().map(ToString::to_string).collect(),
    }
}

fn folder_state(state: &FolderState) -> String {
    match state {
        FolderState::Running => "running".to_owned(),
        FolderState::Paused(PauseReason::DeleteGuard(DeleteSource::Local)) => {
            "paused: the delete guard holds local deletes".to_owned()
        }
        FolderState::Paused(PauseReason::DeleteGuard(DeleteSource::Incoming)) => {
            "paused: the delete guard holds incoming deletes".to_owned()
        }
        FolderState::Paused(PauseReason::MarkerMissing) => {
            "paused: the .syncroh marker is missing".to_owned()
        }
        FolderState::Paused(PauseReason::ClonedIdentity) => {
            "stopped: another device signs with this device's identity".to_owned()
        }
        FolderState::IdentityMismatch => {
            "stopped: .syncroh/identity does not name this folder of this device; check that \
             the path is right and its disk is mounted, then `syncroh folder rebind` if this \
             directory holds the folder's files"
                .to_owned()
        }
        FolderState::Failed(reason) => format!("failed: {reason}"),
    }
}

async fn folder_rows(node: &Node) -> Result<Vec<FolderRow>, ApiError> {
    let status = node_status(node).await?;
    let log = log_if_enrolled(node).await?;
    folder_rows_of(node, &status, log.as_ref()).await
}

async fn device_list(node: &Node) -> Answer {
    let spec = log(node).await?.head_spec();
    let status = node_status(node).await?;
    let rows = spec
        .devices
        .iter()
        .map(|device| DeviceRow {
            name: device.name.clone(),
            fingerprint: fingerprint_text(&device.fingerprint),
            endpoint_id: hex(&device.endpoint_id),
            groups: device.groups.clone(),
            admin: spec.admins.contains(&device.name),
            this_device: device.fingerprint == status.device,
            connected: status
                .peers
                .iter()
                .any(|peer| peer.device == device.fingerprint),
        })
        .collect();
    Ok(Reply::Devices(rows))
}

async fn apply_checked(node: &Node, spec: ClusterSpec) -> Answer {
    super::proposals::apply_or_propose(node, spec).await
}

async fn apply(node: &Node, spec: ClusterSpec, root_signed: Vec<Entry>) -> Answer {
    if root_signed.is_empty() {
        return super::proposals::apply_or_merge(node, spec).await;
    }
    let entries = node
        .apply_root_signed(spec, root_signed)
        .await
        .map_err(failed)?;
    let last = entries
        .last()
        .expect("apply_root_signed always appends the spec update last");
    Ok(Reply::Applied {
        entries: entries.len(),
        head: last.hash().map_err(failed)?.to_string(),
    })
}

async fn device_remove(node: &Node, name: &str) -> Answer {
    let mut spec = log(node).await?.head_spec();
    let device = spec
        .device(name)
        .ok_or_else(|| ApiError::new(format!("the cluster spec lists no device {name:?}")))?;
    if device.fingerprint == node.device() {
        return Err(ApiError::new(
            "refusing to remove this device from its own cluster; run this on another admin",
        ));
    }
    spec.devices.retain(|device| device.name != name);
    spec.admins.retain(|admin| admin != name);
    for folder in &mut spec.folders {
        folder.devices.retain(|device| device != name);
        folder.receive_only.retain(|device| device != name);
        folder.send_only.retain(|device| device != name);
    }
    apply_checked(node, spec).await
}

async fn folder_share(node: &Node, id: &str, devices: Vec<String>) -> Answer {
    let mut spec = log(node).await?.head_spec();
    if let Some(unknown) = devices.iter().find(|name| spec.device(name).is_none()) {
        return Err(ApiError::new(format!(
            "the cluster spec lists no device {unknown:?}"
        )));
    }
    if let Some(folder) = spec.folders.iter_mut().find(|folder| folder.id == id) {
        let before = folder.devices.len();
        for name in devices {
            if !folder.devices.contains(&name) {
                folder.devices.push(name);
            }
        }
        if folder.devices.len() == before {
            return Err(ApiError::new(format!(
                "folder {id:?} is already shared with those devices"
            )));
        }
    } else {
        // A new folder entry includes this device when it holds the folder, so sharing a
        // folder it just added does not shut it out of its own folder.
        let status = node_status(node).await?;
        let holds_it = status.folders.iter().any(|folder| folder.id == id);
        let me = spec
            .devices
            .iter()
            .find(|device| device.fingerprint == status.device)
            .filter(|_| holds_it)
            .map(|device| device.name.clone());
        let mut members: Vec<String> = me.into_iter().collect();
        for name in devices {
            if !members.contains(&name) {
                members.push(name);
            }
        }
        spec.folders.push(FolderEntry {
            id: id.to_owned(),
            devices: members,
            groups: Vec::new(),
            receive_only: Vec::new(),
            send_only: Vec::new(),
        });
    }
    apply_checked(node, spec).await
}

async fn admin_demote(node: &Node, name: &str) -> Answer {
    let mut spec = log(node).await?.head_spec();
    if !spec.admins.iter().any(|admin| admin == name) {
        return Err(ApiError::new(format!("{name:?} is not an admin")));
    }
    spec.admins.retain(|admin| admin != name);
    apply_checked(node, spec).await
}

async fn cluster_status(node: &Node) -> Answer {
    let log = log(node).await?;
    let status = node_status(node).await?;
    let spec = log.head_spec();
    let own_heads: Vec<String> = log.heads().iter().map(ToString::to_string).collect();
    let devices = spec
        .devices
        .iter()
        .map(|device| {
            let this_device = device.fingerprint == status.device;
            let heads = if this_device {
                own_heads.clone()
            } else {
                status
                    .log_heads
                    .get(&device.fingerprint)
                    .map(|heads| heads.iter().map(ToString::to_string).collect())
                    .unwrap_or_default()
            };
            DeviceHeadRow {
                name: device.name.clone(),
                this_device,
                connected: status
                    .peers
                    .iter()
                    .any(|peer| peer.device == device.fingerprint),
                heads,
            }
        })
        .collect();
    Ok(Reply::ClusterStatus(ClusterStatusReply {
        cluster_name: log.cluster_name().to_owned(),
        head: log.head().to_string(),
        entries: log.entries().count(),
        other_heads: log
            .fork()
            .map(|fork| fork.other_heads.iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
        merge_with: log.merge_target().map(|hash| hash.to_string()),
        admins: spec.admins.clone(),
        folders: spec.folders.len(),
        devices,
    }))
}

/// Rows from `start` until about [`PAGE_BYTES`], and the start of the next page. Each page
/// lists again, so a list that changes between pages may skip or repeat a row.
fn page<T, R>(
    items: Vec<T>,
    start: usize,
    size: impl Fn(&T) -> usize,
    row: impl Fn(T) -> R,
) -> (Vec<R>, Option<usize>) {
    let total = items.len();
    let mut rows = Vec::new();
    let mut bytes = 0;
    for item in items.into_iter().skip(start) {
        if !rows.is_empty() && bytes + size(&item) > PAGE_BYTES {
            break;
        }
        bytes += size(&item);
        rows.push(row(item));
    }
    let end = start.saturating_add(rows.len());
    (rows, (end < total).then_some(end))
}

/// A row's bytes beyond its strings: lengths, numbers and the short labels.
const ROW_OVERHEAD: usize = 64;

async fn conflict_list(node: &Node, start: usize) -> Answer {
    let copies = node.conflict_copies().await.map_err(failed)?;
    let (rows, next) = page(
        copies,
        start,
        |(folder, path)| folder.len() + path.as_str().len() + ROW_OVERHEAD,
        |(folder, path)| ConflictRow {
            folder,
            path: path.to_string(),
        },
    );
    Ok(Reply::Conflicts { rows, next })
}

async fn trash_list(node: &Node, folder: &str, start: usize) -> Answer {
    let entries = node.list_trash(folder).await.map_err(failed)?;
    let (rows, next) = page(
        entries,
        start,
        |entry| entry.id.as_str().len() + entry.path.as_str().len() + ROW_OVERHEAD,
        |entry| TrashRow {
            id: entry.id.to_string(),
            path: entry.path.to_string(),
            reason: match entry.reason {
                TrashReason::Replaced => "replaced",
                TrashReason::Deleted => "deleted",
            }
            .to_owned(),
            kind: match entry.kind {
                Kind::File => "file",
                Kind::Dir => "dir",
                Kind::Symlink => "symlink",
            }
            .to_owned(),
            size: entry.size,
            trashed_at_s: entry.trashed_at_s,
        },
    );
    Ok(Reply::Trash { rows, next })
}

fn reloaded(outcome: Result<ReloadOutcome, NodeError>) -> Answer {
    let outcome = outcome.map_err(failed)?;
    Ok(Reply::Reloaded(ReloadSummary {
        added: outcome.added,
        removed: outcome.removed,
        restarted: outcome.restarted,
        ignore_changed: outcome.ignore_changed,
        needs_restart: outcome
            .needs_restart
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::{PAGE_BYTES, page};

    #[test]
    fn pages_cover_every_row_once_under_the_budget() {
        let items: Vec<usize> = (0..1000).collect();
        let size = |_: &usize| PAGE_BYTES / 300;
        let mut seen = Vec::new();
        let mut start = Some(0);
        let mut pages = 0;
        while let Some(from) = start {
            let (rows, next) = page(items.clone(), from, size, |item| item);
            assert!(rows.len() * (PAGE_BYTES / 300) <= PAGE_BYTES);
            seen.extend(rows);
            start = next;
            pages += 1;
        }
        assert_eq!(seen, items);
        assert_eq!(pages, 4);
        // A row bigger than the budget still goes out alone rather than stalling the listing.
        let (rows, next) = page(vec![1, 2], 0, |_| PAGE_BYTES * 2, |item| item);
        assert_eq!((rows, next), (vec![1], Some(1)));
        assert_eq!(
            page(Vec::<u8>::new(), 0, |_| 1, |item| item),
            (vec![], None)
        );
    }
}
