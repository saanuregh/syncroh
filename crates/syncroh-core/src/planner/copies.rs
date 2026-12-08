// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Conflict copies of remote losers, and the resolutions that wait for them. A device that
//! resolves a conflict in favour of its own version fetches the other device's version as a
//! conflict copy. It publishes the resolution (decision 64) only once that copy is here, or
//! once no device holds that content any more ([`Command::RequestBlocks`]): the losing device
//! replaces its file when it takes the resolution, and serves that content no more, so
//! publishing first could leave the copy with no source. Waits are saved
//! ([`PlannerState::copy_waits`]), so a restart resumes them.
//!
//! [`PlannerState::copy_waits`]: super::PlannerState::copy_waits

use super::{Command, DiskState, OldFile, Planner, ReplacePlan, WaitingCopy};
use crate::index::{FileRecord, IndexEntry};
use crate::paths::NfcPath;

/// A remote loser's conflict copy that is not here yet.
pub(super) struct CopyWait {
    /// The path whose resolution keeps the loser under this copy name.
    main: NfcPath,
    /// The loser's record under the copy name.
    copy: FileRecord,
    /// The resolution, once its step committed.
    resolution: Option<IndexEntry>,
    /// A fetch or step for the copy is in flight; false for a wait restored after a restart
    /// until the first full scan resumes it.
    started: bool,
}

impl Planner {
    /// Starts fetching `copy`, the remote loser of the conflict at `main`, unless a step
    /// already creates that name.
    pub(super) fn start_remote_copy(
        &mut self,
        main: &NfcPath,
        copy: FileRecord,
        out: &mut Vec<Command>,
    ) {
        let path = copy.path.clone();
        if !self.ops.contains_key(&path) {
            self.fetch_or_replace(copy_plan(&copy), None, None, false, out);
        }
        if self.ops.contains_key(&path) {
            let wait = CopyWait {
                main: main.clone(),
                copy,
                resolution: None,
                started: true,
            };
            self.copy_waits.insert(path, wait);
        }
    }

    /// Queues a committed resolution for publishing, or keeps it until its copies are here:
    /// every wait at its path holds the latest one.
    pub(super) fn queue_resolution(&mut self, entry: IndexEntry) {
        let mut waiting = false;
        for wait in self.copy_waits.values_mut() {
            if wait.main == entry.record.path {
                wait.resolution = Some(entry.clone());
                waiting = true;
            }
        }
        if !waiting {
            self.resolutions.push(entry);
        }
    }

    /// The copy at `copy` landed, or failed because no device holds its content: the
    /// resolution waiting for it goes out, unless a newer step at its path is in flight,
    /// whose record will replace it, or another remote loser's copy at that path is not here
    /// yet (that wait holds it too): once out, the losing devices replace their versions.
    pub(super) fn copy_done(&mut self, copy: &NfcPath) {
        let Some(wait) = self.copy_waits.remove(copy) else {
            return;
        };
        let Some(entry) = wait.resolution else {
            return;
        };
        let other_copy_waits = self
            .copy_waits
            .values()
            .any(|other| other.main == wait.main);
        if !other_copy_waits && !self.ops.contains_key(&entry.record.path) {
            self.resolutions.push(entry);
        }
    }

    pub(super) fn saved_copy_waits(&self) -> Vec<WaitingCopy> {
        self.copy_waits
            .values()
            .map(|wait| WaitingCopy {
                copy: wait.copy.clone(),
                main: wait.main.clone(),
                resolution: wait.resolution.clone(),
            })
            .collect()
    }

    pub(super) fn restore_copy_waits(&mut self, saved: Vec<WaitingCopy>) {
        for saved in saved {
            let wait = CopyWait {
                main: saved.main,
                copy: saved.copy,
                resolution: saved.resolution,
                started: false,
            };
            self.copy_waits.insert(wait.copy.path.clone(), wait);
        }
    }

    /// After a full scan, resumes the waits a restart left: a copy the scan found here (it
    /// landed before the restart) releases its resolution, and any other is fetched again.
    pub(super) fn resume_copy_waits(&mut self, out: &mut Vec<Command>) {
        let restored: Vec<NfcPath> = self
            .copy_waits
            .iter()
            .filter(|(_, wait)| !wait.started)
            .map(|(path, _)| path.clone())
            .collect();
        for path in restored {
            if self.on_disk(&path) {
                self.copy_done(&path);
                continue;
            }
            if !self.ops.contains_key(&path) && !self.ancestor_busy(&path) {
                let plan = self.copy_waits.get(&path).map(|wait| copy_plan(&wait.copy));
                if let Some(plan) = plan {
                    self.fetch_or_replace(plan, None, None, false, out);
                }
            }
            if !self.ops.contains_key(&path) {
                // Nothing to fetch (no content hash) or nowhere to put it yet: do not hold the
                // resolution back for it.
                self.copy_done(&path);
            } else if let Some(wait) = self.copy_waits.get_mut(&path) {
                wait.started = true;
            }
        }
    }
}

fn copy_plan(copy: &FileRecord) -> ReplacePlan {
    ReplacePlan {
        record: copy.clone(),
        expected: DiskState::Absent,
        old: OldFile::Trash,
    }
}
