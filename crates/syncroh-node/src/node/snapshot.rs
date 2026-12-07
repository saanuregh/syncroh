// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `cluster snapshot` (plan M2 decisions 13, 14): the node builds the snapshot of the log
//! head, the CLI signs it with the root key rebuilt from the recovery words in its own
//! process, and the node appends it, which prunes the entries before it into the log archive
//! in the same commit.

use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Entry, EntryBody, Log, SNAPSHOT_VERSION};

use super::admin::extend;
use super::rotation::gate_below;
use super::{Node, NodeError};
use crate::transport::blocking;

/// What `cluster snapshot` must sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPlan {
    /// The unsigned snapshot of the head.
    pub entry: Entry,
    /// The root on the head's branch, which alone signs it.
    pub root: Fingerprint,
}

impl Node {
    /// Whether a late entry for pruned history was refused; cluster changes are frozen until
    /// a merge.
    pub fn history_conflict(&self) -> bool {
        self.transport.refused_late().is_some()
    }

    /// The snapshot of the head; refused while the log is forked, a late entry was refused,
    /// or a member must upgrade.
    pub async fn snapshot_plan(&self) -> Result<SnapshotPlan, NodeError> {
        let gate = self.version_gate(SNAPSHOT_VERSION);
        self.refuse_while_frozen()?;
        let log = self.log().await?;
        gate_below(&log, SNAPSHOT_VERSION, gate)?;
        Ok(SnapshotPlan {
            entry: log.snapshot()?,
            root: log.head_root(),
        })
    }

    /// Appends a snapshot the CLI signed with the head's root, which must extend the head,
    /// and prunes the entries before it. Returns how many entries were archived.
    pub async fn apply_snapshot(&self, entry: Entry) -> Result<usize, NodeError> {
        if !matches!(entry.body, EntryBody::Snapshot { .. }) {
            return Err(NodeError::BadRootEntries("the entry is not a snapshot"));
        }
        let gate = self.version_gate(SNAPSHOT_VERSION);
        self.refuse_while_frozen()?;
        let _applying = self.applying.lock().await;
        let (store, root) = (self.store.clone(), self.root);
        let archived = blocking(move || -> Result<usize, NodeError> {
            let mut log = Log::verify_from_root(&root, &store.log_entries()?)?;
            gate_below(&log, SNAPSHOT_VERSION, gate)?;
            log.snapshot()?;
            extend(&mut log, &entry)?;
            let kept: Vec<Entry> = log.entries().cloned().collect();
            Ok(store.rebase_log(&kept, &[])?)
        })
        .await?;
        self.transport.reload_log().await?;
        Ok(archived)
    }
}
