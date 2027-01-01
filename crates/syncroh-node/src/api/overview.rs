// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What state this device is in, and what waits for the user ([`Command::Overview`]). The web
//! UI, the tray and the phone apps all show what is decided here, so they never disagree.
//!
//! [`Command::Overview`]: super::Command::Overview

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::folder_rows::{DEVICE_PAUSED, HELD_INCOMING, HELD_LOCAL, MARKER_MISSING, RUNNING};
use super::handlers::Answer;
use super::snapshot::Snapshot;
use super::{FolderRow, Reply, StatusReply};
use crate::node::Node;
use crate::text::{count, names_or, short_fingerprint, span, url_part};

/// A state, worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Health {
    /// It failed and does not sync until someone fixes it.
    Failed,
    /// It was stopped for safety and does not sync until someone fixes it.
    Stopped,
    /// It waits for a decision of the user.
    NeedsYou,
    Paused,
    /// This device pins no cluster; it can only join one.
    NotInCluster,
    /// The device pinned its cluster and waits for a member to enroll it.
    WaitingToJoin,
    /// Files are still to be fetched.
    Fetching,
    /// Scanning, applying or pulling changes.
    Syncing,
    /// Synced as far as this device knows, with no other device connected.
    Offline,
    Synced,
}

/// A state in words: a short label and the longer explanation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub health: Health,
    /// A few words, such as `syncing · 12 files`.
    pub label: String,
    pub detail: String,
}

impl State {
    fn new(health: Health, label: impl Into<String>, detail: impl Into<String>) -> State {
        State {
            health,
            label: label.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview {
    /// This device's name.
    pub device: String,
    /// The worst that is true of the whole device.
    pub state: State,
    /// Whether the user paused syncing on this device.
    pub paused: bool,
    /// The other devices in the cluster, and how many of them are connected.
    pub others: usize,
    pub others_online: usize,
    pub folders: Vec<FolderOverview>,
    /// Folders the cluster shares with this device that it has not added, by id.
    pub offered: Vec<String>,
    /// What waits for the user, worst first.
    pub needs: Vec<Need>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderOverview {
    pub id: String,
    pub path: PathBuf,
    pub state: State,
}

/// Something that waits for the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    /// Stays the same while this need lasts, so a client can tell a new one from an old one.
    pub id: String,
    pub kind: NeedKind,
    /// The folder's id, `Cluster`, `Conflicts` or `Proposal`.
    pub subject: String,
    /// One or two sentences.
    pub text: String,
}

impl Need {
    /// Where the web UI shows it, for its links and [`Command::UiLogin`](super::Command::UiLogin).
    pub fn page(&self) -> String {
        match self.kind {
            NeedKind::Cluster => "/cluster".to_owned(),
            NeedKind::BrokenFolder | NeedKind::Folder | NeedKind::NotStored => {
                folder_page(&self.subject)
            }
            NeedKind::Conflicts => "/conflicts".to_owned(),
            NeedKind::Proposal => "/proposals".to_owned(),
        }
    }
}

/// The web UI's page of the folder `id`.
pub fn folder_page(id: &str) -> String {
    format!("/folders/{}", url_part(id))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NeedKind {
    /// Something about the whole cluster, such as conflicting changes to it.
    Cluster,
    /// A folder that stopped or failed.
    BrokenFolder,
    /// A folder with held deletes, out-of-sync paths or a missing marker.
    Folder,
    /// Files this device cannot store until someone renames them, say.
    NotStored,
    Conflicts,
    /// A proposal this device may approve.
    Proposal,
}

pub(super) async fn answer(node: &Arc<Node>) -> Answer {
    let snapshot = Snapshot::load(node).await?;
    let needs = needs(&snapshot);
    let (others_online, others) = snapshot.online();
    let folders = snapshot
        .status
        .folders
        .iter()
        .map(|folder| FolderOverview {
            id: folder.id.clone(),
            path: folder.path.clone(),
            state: folder_state(folder),
        })
        .collect();
    let offered = offered(node, &snapshot.status);
    Ok(Reply::Overview(Overview {
        device: snapshot.status.device.name.clone(),
        state: device_state(&snapshot, needs.len()),
        paused: snapshot.status.paused,
        others,
        others_online,
        folders,
        offered,
        needs,
    }))
}

/// The folders whose members include this device in the spec the node enforces, which expands
/// groups, without those it has already.
fn offered(node: &Node, status: &StatusReply) -> Vec<String> {
    let me = node.device();
    node.transport()
        .spec()
        .folders
        .into_iter()
        .filter(|(id, folder)| {
            folder.members.contains(&me) && status.folders.iter().all(|added| added.id != *id)
        })
        .map(|(id, _)| id)
        .collect()
}

/// Which side's deletes the delete guard holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    Local,
    Incoming,
}

pub(crate) fn held(folder: &FolderRow) -> Option<Held> {
    match folder.state.as_str() {
        HELD_LOCAL => Some(Held::Local),
        HELD_INCOMING => Some(Held::Incoming),
        _ => None,
    }
}

/// Stopped or failed: the folder does not sync until someone fixes it.
pub(crate) fn broken(folder: &FolderRow) -> bool {
    folder.state.starts_with("stopped:") || folder.state.starts_with("failed:")
}

/// The reason after `paused: `, `stopped: ` or `failed: `.
pub(crate) fn reason(folder: &FolderRow) -> &str {
    folder
        .state
        .split_once(": ")
        .map_or(folder.state.as_str(), |(_, reason)| reason)
}

pub(crate) fn folder_state(folder: &FolderRow) -> State {
    let n = folder.held_deletes.count;
    match folder.state.as_str() {
        HELD_LOCAL => State::new(
            Health::NeedsYou,
            format!("held · {n} deletes"),
            format!(
                "The delete guard holds {} on this device. Send them or bring the files back.",
                count(n, "delete")
            ),
        ),
        HELD_INCOMING => State::new(
            Health::NeedsYou,
            format!("held · {n} incoming"),
            format!(
                "The delete guard holds {} from other devices. Apply them or keep the files.",
                count(n, "delete")
            ),
        ),
        MARKER_MISSING => State::new(
            Health::Paused,
            "paused · no marker",
            "The .syncroh marker is missing. Is the disk mounted?",
        ),
        RUNNING => running(folder),
        state if state.starts_with("paused:") => {
            State::new(Health::Paused, "paused", reason(folder))
        }
        state if state.starts_with("stopped: .syncroh/identity") => {
            State::new(Health::Stopped, "stopped · wrong folder", reason(folder))
        }
        state if state.starts_with("stopped:") => {
            State::new(Health::Stopped, "stopped", reason(folder))
        }
        _ => State::new(Health::Failed, "failed", reason(folder)),
    }
}

fn running(folder: &FolderRow) -> State {
    let out_of_sync = folder.out_of_sync.count;
    if out_of_sync > 0 {
        return State::new(
            Health::NeedsYou,
            format!("{out_of_sync} out of sync"),
            format!(
                "Send-only: {} differ from the cluster. Override pushes this device's version.",
                count(out_of_sync, "path")
            ),
        );
    }
    if folder.pending_fetches > 0 {
        return State::new(
            Health::Fetching,
            format!("fetching {}", folder.pending_fetches),
            format!(
                "{} still to fetch from other devices.",
                count(folder.pending_fetches, "file")
            ),
        );
    }
    if folder.busy {
        return State::new(
            Health::Syncing,
            "syncing",
            "Scanning, applying or pulling changes.",
        );
    }
    if let Some((files, text)) = folder.not_stored_need() {
        return State::new(Health::NeedsYou, format!("{files} not stored"), text);
    }
    State::new(Health::Synced, "synced", "Nothing to send or fetch.")
}

/// The whole device's state, with `needs` things waiting for the user.
pub(crate) fn device_state(snapshot: &Snapshot, needs: usize) -> State {
    let folders = &snapshot.status.folders;
    let broken: Vec<&str> = folders
        .iter()
        .filter(|folder| broken(folder))
        .map(|folder| folder.id.as_str())
        .collect();
    if !broken.is_empty() {
        let failed = folders
            .iter()
            .any(|folder| folder.state.starts_with("failed:"));
        let (health, word) = if failed {
            (Health::Failed, "failed")
        } else {
            (Health::Stopped, "stopped")
        };
        return State::new(
            health,
            format!("{} {word}", count(broken.len(), "folder")),
            format!("Not syncing until fixed: {}.", broken.join(", ")),
        );
    }
    if needs > 0 {
        return State::new(
            Health::NeedsYou,
            format!("{needs} need you"),
            "Held deletes, conflicts, proposals or files not stored wait for you. See Needs you.",
        );
    }
    if snapshot.status.paused {
        return State::new(
            Health::Paused,
            "paused",
            "You paused syncing on this device. Other devices go on.",
        );
    }
    if !snapshot.status.in_cluster {
        return State::new(
            Health::NotInCluster,
            "not in a cluster",
            "Join a cluster with an invite from a device that is in it.",
        );
    }
    if !snapshot.status.enrolled {
        return State::new(
            Health::WaitingToJoin,
            "waiting to be added",
            "This device pinned its cluster and waits for a member to bring it the cluster's log.",
        );
    }
    let fetching: usize = folders.iter().map(|folder| folder.pending_fetches).sum();
    if fetching > 0 {
        return State::new(
            Health::Fetching,
            format!("syncing · {}", count(fetching, "file")),
            "Work in progress, nothing to decide.",
        );
    }
    if folders.iter().any(|folder| folder.busy) {
        return State::new(
            Health::Syncing,
            "syncing",
            "Work in progress, nothing to decide.",
        );
    }
    let (online, others) = snapshot.online();
    if others > 0 && online == 0 {
        return State::new(
            Health::Offline,
            "no device online",
            "Up to date as far as this device knows.",
        );
    }
    State::new(
        Health::Synced,
        "all synced",
        "Every folder is synced and nothing waits.",
    )
}

/// What waits for the user, worst first: cluster warnings, stopped folders, held deletes and
/// out-of-sync paths, files not stored here, conflicts, proposals.
pub(crate) fn needs(snapshot: &Snapshot) -> Vec<Need> {
    let mut needs = Vec::new();
    for warning in cluster_warnings(&snapshot.status) {
        needs.push(Need {
            id: warning.id.to_owned(),
            kind: NeedKind::Cluster,
            subject: "Cluster".to_owned(),
            text: format!("{} {}", warning.title, warning.brief),
        });
    }
    let folders = &snapshot.status.folders;
    for folder in folders.iter().filter(|folder| broken(folder)) {
        needs.push(Need {
            id: format!("folder-broken-{}", folder.id),
            kind: NeedKind::BrokenFolder,
            subject: folder.id.clone(),
            text: reason(folder).to_owned(),
        });
    }
    for folder in folders {
        if let Some(text) = folder_need(folder) {
            needs.push(Need {
                id: format!("folder-{}", folder.id),
                kind: NeedKind::Folder,
                subject: folder.id.clone(),
                text,
            });
        }
    }
    for folder in folders.iter().filter(|folder| !broken(folder)) {
        if let Some((_, text)) = folder.not_stored_need() {
            needs.push(Need {
                id: format!("not-stored-{}", folder.id),
                kind: NeedKind::NotStored,
                subject: folder.id.clone(),
                text,
            });
        }
    }
    let conflicts = snapshot.conflicts();
    if conflicts > 0 {
        let by_folder: Vec<String> = folders
            .iter()
            .filter(|folder| folder.conflicts > 0)
            .map(|folder| format!("{} {}", folder.id, folder.conflicts))
            .collect();
        let copies = if conflicts == 1 {
            "1 conflict copy".to_owned()
        } else {
            format!("{conflicts} conflict copies")
        };
        needs.push(Need {
            id: "conflicts".to_owned(),
            kind: NeedKind::Conflicts,
            subject: "Conflicts".to_owned(),
            text: format!("{copies}: {}.", by_folder.join(", ")),
        });
    }
    for proposal in snapshot.awaiting_me() {
        needs.push(Need {
            id: format!("proposal-{}", proposal.id),
            kind: NeedKind::Proposal,
            subject: "Proposal".to_owned(),
            text: format!(
                "{} proposes: {}. {} of {} approvals, expires in {}.",
                proposal.proposer,
                snapshot.proposal_summary(proposal),
                proposal.approvals,
                proposal.required,
                span(proposal.expires_s.saturating_sub(snapshot.now_s))
            ),
        });
    }
    needs
}

/// What a folder that is not broken waits for. A folder at rest because the user paused the
/// whole device waits for nothing.
fn folder_need(folder: &FolderRow) -> Option<String> {
    let n = folder.held_deletes.count;
    match held(folder) {
        Some(Held::Local) => Some(format!(
            "The delete guard holds {} on this device. Nothing was sent to {}.",
            count(n, "delete"),
            names_or(&folder.shared_with, "any other device")
        )),
        Some(Held::Incoming) => Some(format!(
            "The delete guard holds {} from other devices.",
            count(n, "delete")
        )),
        None if folder.out_of_sync.count > 0 => Some(format!(
            "{} differ from the cluster on this send-only device.",
            count(folder.out_of_sync.count, "path")
        )),
        None if folder.state == DEVICE_PAUSED => None,
        None if folder.state.starts_with("paused:") => Some(format!("Paused: {}.", reason(folder))),
        None => None,
    }
}

/// A cluster-wide warning shown among the [`Need`]s and as a callout on the web UI's `/cluster` page.
pub(crate) struct ClusterWarning {
    pub(crate) id: &'static str,
    pub(crate) bad: bool,
    pub(crate) title: &'static str,
    /// Short action line for Overview's single-line "Needs you" row.
    pub(crate) brief: String,
    /// Full guidance for the `/cluster` callout.
    pub(crate) detail: String,
}

/// Active cluster-wide warnings from `status`, worst first.
pub(crate) fn cluster_warnings(status: &StatusReply) -> Vec<ClusterWarning> {
    let mut warnings = Vec::new();
    if status.competing_root_rotations {
        warnings.push(ClusterWarning {
            id: "cluster-rotations",
            bad: true,
            title: "Competing root rotations; cluster changes are frozen.",
            brief: "Two root rotations compete until one side's root signs a merge.".to_owned(),
            detail: "Two root rotations compete on different branches until one side's root signs \
                     a merge."
                .to_owned(),
        });
    }
    if status.cluster_changes_conflict {
        warnings.push(ClusterWarning {
            id: "cluster-fork",
            bad: true,
            title: "Cluster changes conflict; cluster changes are frozen.",
            brief: "Resolve with syncroh cluster export and syncroh cluster apply.".to_owned(),
            detail: "Resolve with syncroh cluster export, then syncroh cluster apply to merge the \
                     conflicting head."
                .to_owned(),
        });
    }
    if status.pruned_history_conflict {
        warnings.push(ClusterWarning {
            id: "cluster-pruned",
            bad: true,
            title: "An entry arrived for pruned history; cluster changes are frozen.",
            brief: "Resolve with syncroh cluster export and syncroh cluster apply.".to_owned(),
            detail: "Resolve with syncroh cluster export, then syncroh cluster apply to merge."
                .to_owned(),
        });
    }
    if let Some(root) = &status.root_rotated_to {
        warnings.push(ClusterWarning {
            id: "cluster-root-rotated",
            bad: false,
            title: "The cluster root rotated.",
            brief: format!(
                "Update [cluster] root to sha384:{} in syncroh.toml and restart.",
                short_fingerprint(root)
            ),
            detail: format!(
                "Update [cluster] root to {root} in syncroh.toml and restart the daemon; until \
                 then a leaked old root could still disrupt this device."
            ),
        });
    }
    warnings
}
