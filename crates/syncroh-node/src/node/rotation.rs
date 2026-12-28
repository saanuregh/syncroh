// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The cluster's identity across root rotations (plan M2 decisions 7-9, 22): `root rotate`,
//! the cluster ID taken from the stored log, and the version gate for entries that need a
//! newer protocol. As with admin certificates, both root keys stay in the CLI's process; the
//! node only verifies and appends the signed rotation.

use std::sync::Arc;

use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Entry, EntryBody, Log, LogError, LogHash, ROTATION_VERSION};

use super::admin::extend;
use super::control::Control;
use super::{Node, NodeError};
use crate::config::Config;
use crate::store::Store;
use crate::transport::{Shared, blocking};

/// What `root rotate` must sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationPlan {
    /// The current log head, the rotation's parent.
    pub head: LogHash,
    /// The root on the head's branch, which must sign the rotation with the new root.
    pub root: Fingerprint,
    /// The genesis root's fingerprint, which stays the cluster ID.
    pub cluster_id: Fingerprint,
}

impl Node {
    /// The root fingerprint this node verifies the log from (`cluster.root` at start, or as
    /// a join pinned it). A zero fingerprint before one is pinned, when there is no log.
    pub fn pinned_root(&self) -> Fingerprint {
        self.transport.root()
    }

    /// The root on the membership log head's branch, or [`Node::pinned_root`] before
    /// enrollment. Differs from `pinned_root` after a rotation until this device re-pins and
    /// restarts.
    pub fn head_root(&self) -> Fingerprint {
        self.transport.head_root()
    }

    /// Checks that a rotation can be appended now and names what to sign.
    pub async fn rotation_plan(&self) -> Result<RotationPlan, NodeError> {
        let gate = self.version_gate(ROTATION_VERSION);
        let log = self.log().await?;
        check_rotation_allowed(&log, gate)?;
        Ok(RotationPlan {
            head: log.head(),
            root: log.head_root(),
            cluster_id: log.cluster_id(),
        })
    }

    /// Appends a rotation signed in the CLI by the head's root and the new root. It must
    /// extend the head.
    pub async fn apply_rotation(&self, entry: Entry) -> Result<Entry, NodeError> {
        if !matches!(entry.body, EntryBody::RootRotate { .. }) {
            return Err(NodeError::BadRootEntries(
                "the entry is not a root rotation",
            ));
        }
        let gate = self.version_gate(ROTATION_VERSION);
        self.refuse_while_frozen()?;
        let _applying = self.applying.lock().await;
        let rotation = entry.clone();
        let build = move |log: &mut Log| -> Result<Vec<Entry>, NodeError> {
            check_rotation_allowed(log, gate)?;
            extend(log, &rotation)?;
            Ok(vec![rotation])
        };
        let (_, update) = self.transport.append_own(build).await?;
        if update.spec_changed {
            let spec = self.transport.spec();
            let _ = self.control.send(Control::SpecApplied(Box::new(spec)));
        }
        Ok(entry)
    }

    /// Refuses a cluster change while a late entry for pruned history was refused
    /// ([`Log::history_conflict`]); the stored log this node checks changes against does not
    /// hold that state, the transport's does.
    pub(super) fn refuse_while_frozen(&self) -> Result<(), NodeError> {
        if self.transport.refused_late().is_some() {
            return Err(LogError::PrunedHistoryConflict.into());
        }
        Ok(())
    }

    /// `Ok` when an entry needing protocol `version` may be created as far as the members go:
    /// always for version 1, otherwise when [`Node::all_members_support`] says so. Callers
    /// apply it only while the log's `min_version` is still below `version`, since the gate
    /// guards the first such entry (decision 22).
    pub(super) fn version_gate(&self, version: u32) -> Result<(), NodeError> {
        if version <= 1 {
            return Ok(());
        }
        let protocol = u16::try_from(version).unwrap_or(u16::MAX);
        self.all_members_support(protocol)
            .map_err(|lagging| NodeError::MembersMustUpgrade { version, lagging })
    }
}

/// Fails with `gate`'s error while the head's `min_version` is below `version`.
pub(super) fn gate_below(
    log: &Log,
    version: u32,
    gate: Result<(), NodeError>,
) -> Result<(), NodeError> {
    if log.head_spec().min_version < version {
        gate?;
    }
    Ok(())
}

fn check_rotation_allowed(log: &Log, gate: Result<(), NodeError>) -> Result<(), NodeError> {
    if log.fork().is_some() {
        return Err(LogError::Forked.into());
    }
    gate_below(log, ROTATION_VERSION, gate)
}

/// The cluster ID this node runs with: its stored log's genesis root once it holds a log
/// (a configured `cluster.id` must agree, and a root must be pinned), otherwise
/// [`Config::cluster_id`], which is `None` while no root is pinned.
pub(super) async fn cluster_id(
    store: &Arc<Store>,
    config: &Config,
) -> Result<Option<Fingerprint>, NodeError> {
    let (store, configured, fallback) = (store.clone(), config.cluster_id, config.cluster_id());
    let pinned = config.cluster_root.is_some();
    blocking(move || {
        let entries = store.log_entries()?;
        let Some(first) = entries.first() else {
            return Ok(fallback);
        };
        if !pinned {
            return Err(NodeError::NoClusterRoot);
        }
        let log = Log::from_first(first)?;
        match configured {
            Some(configured) if configured != log.cluster_id() => {
                Err(NodeError::ClusterIdMismatch {
                    configured,
                    log: log.cluster_id(),
                })
            }
            _ => Ok(Some(log.cluster_id())),
        }
    })
    .await
}

/// Blocking. The stored log, verified from `root`, knowing what this device pruned and frozen
/// by the late entry the transport's log refused, if any, as that log is
/// ([`Shared::load_log`]).
pub(super) fn stored_log(
    store: &Store,
    root: &Fingerprint,
    refused: Option<LogHash>,
) -> Result<Log, NodeError> {
    Shared::load_log(store, root, refused)
}
