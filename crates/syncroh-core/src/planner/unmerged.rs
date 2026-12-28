// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Records held unmerged at a path this device does not hold yet (decision 68).
//!
//! A device whose path is a placeholder awaiting a scan, or an entry it cannot create, holds
//! neither side of a conflict between two live versions. Merging the incoming record into its
//! own would keep only the winner and fold the loser into its vectors, with no copy anywhere; the device's own later
//! edit would then publish a resolution that covers the loser, and the loser's device would
//! replace it. So the device keeps its own record, and the conflicting record waits here until
//! the path is held, when it merges as on any device that holds the file, or until a record
//! that supersedes it arrives. Merges that lose no content, such as an edit over a delete,
//! still merge. The name check holds a dropped merge of any kind the same way, since its winner
//! would be one only this device knows. The saved state lists these records with the pending
//! ones.

use super::Planner;
use super::retry::newest;
use crate::index::{FileRecord, IndexEntry, LocalState, VectorOrder};

/// Whether `entry` stands for a file this device does not hold yet: a placeholder awaiting a
/// scan, or an entry it cannot create.
pub(super) fn awaits_holding(entry: &IndexEntry) -> bool {
    matches!(entry.local, LocalState::NeedsScan | LocalState::Invalid(_))
}

impl Planner {
    /// Holds `record` unmerged at its path, dropping held records it supersedes.
    pub(super) fn hold_unmerged(&mut self, record: FileRecord) {
        let held = self.unmerged.entry(record.path.clone()).or_default();
        held.push(record);
        *held = newest(std::mem::take(held));
    }

    /// Drops held records the index record now supersedes, and hands the rest of a path this
    /// device now holds back to merge, as records waiting for it.
    pub(super) fn release_unmerged(&mut self) {
        for (path, held) in std::mem::take(&mut self.unmerged) {
            let entry = self.index.get(&path);
            let held: Vec<FileRecord> = held
                .into_iter()
                .filter(|record| {
                    entry.is_none_or(|entry| {
                        !matches!(
                            record.version.compare(&entry.record.version),
                            VectorOrder::Lesser | VectorOrder::Equal
                        )
                    })
                })
                .collect();
            if held.is_empty() {
                continue;
            }
            if entry.is_some_and(awaits_holding) {
                self.unmerged.insert(path, held);
            } else {
                self.waiting.entry(path).or_default().extend(held);
            }
        }
    }

    /// The held records, for the saved state.
    pub(super) fn unmerged_records(&self) -> impl Iterator<Item = &FileRecord> {
        self.unmerged.values().flatten()
    }
}
