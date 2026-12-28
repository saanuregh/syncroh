// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Everything an overview of the node needs, read through the API handlers: what the web UI's
//! pages show, and what [`super::overview`] sums up for the tray and the phone apps.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use syncroh_core::spec::ClusterSpec;

use super::handlers::handle;
use super::{ApiError, Command, DeviceRow, FolderRow, ProposalRow, Reply, StatusReply};
use crate::node::Node;
use crate::spec_text::{SpecChange, proposal_change_list};

/// Everything the shell and most pages show, read through the API handlers.
pub(crate) struct Snapshot {
    pub(crate) status: StatusReply,
    /// Empty before enrollment.
    pub(crate) devices: Vec<DeviceRow>,
    pub(crate) proposals: Vec<ProposalRow>,
    /// The head's spec, once enrolled.
    pub(crate) spec: Option<ClusterSpec>,
    pub(crate) now_s: u64,
}

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub(crate) fn unexpected(reply: Reply) -> ApiError {
    ApiError::new(format!("the node sent an unexpected answer: {reply:?}"))
}

/// Asks the node, as the CLI would over the socket.
pub(crate) async fn ask(node: &Arc<Node>, command: Command) -> Result<Reply, ApiError> {
    handle(node, command).await
}

impl Snapshot {
    pub(crate) async fn load(node: &Arc<Node>) -> Result<Snapshot, ApiError> {
        let status = match ask(node, Command::Status).await? {
            Reply::Status(status) => status,
            other => return Err(unexpected(other)),
        };
        let (mut devices, mut proposals, mut spec) = (Vec::new(), Vec::new(), None);
        if status.enrolled {
            match ask(node, Command::DeviceList).await? {
                Reply::Devices(rows) => devices = rows,
                other => return Err(unexpected(other)),
            }
            match ask(node, Command::ProposalList).await? {
                Reply::Proposals(rows) => proposals = rows,
                other => return Err(unexpected(other)),
            }
            match ask(node, Command::ClusterExport { at: None }).await? {
                Reply::Spec(head) => spec = Some(head),
                other => return Err(unexpected(other)),
            }
        }
        Ok(Snapshot {
            status,
            devices,
            proposals,
            spec,
            now_s: now_s(),
        })
    }

    /// This device's row in the spec.
    pub(crate) fn me(&self) -> Option<&DeviceRow> {
        self.devices.iter().find(|device| device.this_device)
    }

    pub(crate) fn admin(&self) -> bool {
        self.me().is_some_and(|me| me.admin)
    }

    /// Approvals a spec change needs.
    pub(crate) fn approvals(&self) -> usize {
        self.spec.as_ref().map_or(1, |spec| {
            usize::try_from(spec.approvals).unwrap_or(usize::MAX)
        })
    }

    /// The admins besides this device, as "a or b".
    pub(crate) fn other_admins(&self) -> String {
        let names: Vec<&str> = self
            .devices
            .iter()
            .filter(|device| device.admin && !device.this_device)
            .map(|device| device.name.as_str())
            .collect();
        match names.as_slice() {
            [] => "another admin".to_owned(),
            [one] => (*one).to_owned(),
            [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
        }
    }

    /// Why this device may not change the spec, if it may not.
    pub(crate) fn admin_only(&self, what: &str) -> Result<(), String> {
        if self.admin() {
            Ok(())
        } else {
            Err(format!(
                "Only an admin can {what}. Ask {}.",
                self.other_admins()
            ))
        }
    }

    pub(crate) fn conflicts(&self) -> usize {
        self.status
            .folders
            .iter()
            .map(|folder| folder.conflicts)
            .sum()
    }

    /// Open proposals this device has not signed yet and may approve.
    pub(crate) fn awaiting_me(&self) -> Vec<&ProposalRow> {
        let Some(me) = self.me().filter(|me| me.admin) else {
            return Vec::new();
        };
        self.proposals
            .iter()
            .filter(|row| !row.signers.contains(&me.name))
            .collect()
    }

    pub(crate) fn folder(&self, id: &str) -> Option<&FolderRow> {
        self.status.folders.iter().find(|folder| folder.id == id)
    }

    /// The other devices in the spec that are connected, and how many others there are.
    pub(crate) fn online(&self) -> (usize, usize) {
        let others = self.devices.iter().filter(|device| !device.this_device);
        let total = others.clone().count();
        (others.filter(|device| device.connected).count(), total)
    }

    /// One line describing a proposal's change.
    pub(crate) fn proposal_summary(&self, row: &ProposalRow) -> String {
        let lines: Vec<String> = self
            .spec
            .as_ref()
            .map(|head| {
                proposal_change_list(head, &row.body)
                    .iter()
                    .map(SpecChange::sentence)
                    .collect()
            })
            .unwrap_or_default();
        match lines.as_slice() {
            [] => "no changes".to_owned(),
            [one] => one.clone(),
            [first, rest @ ..] => format!("{first} (+{} more)", rest.len()),
        }
    }
}
