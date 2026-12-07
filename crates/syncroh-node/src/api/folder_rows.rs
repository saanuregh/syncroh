// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folder rows of `status` and `folder list`.

use std::collections::BTreeMap;

use syncroh_core::guard::DeleteSource;
use syncroh_core::log::Log;
use syncroh_core::planner::PauseReason;
use syncroh_core::spec::EffectiveSpec;

use super::handlers::{failed, log_if_enrolled, node_status};
use super::{ApiError, FolderRow, MemberHeard, PathSample};
use crate::node::{Detail, FolderState, FolderStatus, Node, NodeStatus};

/// One row per running folder, with the other devices the effective spec shares it with, when
/// each last acknowledged it, and the conflict copies its index holds.
pub(super) async fn folder_rows_of(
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
            let names = |devices: &[syncroh_core::crypto::Fingerprint]| -> Vec<String> {
                devices
                    .iter()
                    .filter_map(|device| {
                        let spec = effective.as_ref()?;
                        Some(spec.devices.get(device)?.name.clone())
                    })
                    .collect()
            };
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
                compaction_waits_on: compaction_waits_on(effective.as_ref(), folder),
                absent: names(&folder.absent),
            }
        })
        .collect())
}

/// The members compaction waits on. A send-only member never acknowledges what it holds out
/// of sync, so it may wait until that member overrides rather than only until it catches up.
fn compaction_waits_on(effective: Option<&EffectiveSpec>, folder: &FolderStatus) -> Vec<String> {
    let Some(spec) = effective else {
        return Vec::new();
    };
    let send_only = spec.folders.get(&folder.id).map(|entry| &entry.send_only);
    folder
        .compaction_waits
        .iter()
        .filter_map(|device| {
            let name = &spec.devices.get(device)?.name;
            Some(if send_only.is_some_and(|set| set.contains(device)) {
                format!("{name} (send-only: until it overrides or catches up)")
            } else {
                name.clone()
            })
        })
        .collect()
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

pub(super) async fn folder_rows(node: &Node) -> Result<Vec<FolderRow>, ApiError> {
    let status = node_status(node).await?;
    let log = log_if_enrolled(node).await?;
    folder_rows_of(node, &status, log.as_ref()).await
}
