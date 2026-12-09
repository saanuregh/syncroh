// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Paths this device leaves alone: those the ignore patterns match and those the policy does
//! not let it `Read`. Both keep their records and are never fetched, written or published.

use super::{Command, Phase, Planner, ScanScope};
use crate::ignore::reevaluate;
use crate::index::{Kind, LocalState};
use crate::paths::NfcPath;
use crate::policy::{Action, Decision, Principal, Resource};

impl Planner {
    /// Whether `path` is ignored or this device is barred from reading it. Without a loaded
    /// policy no path is skipped for reading, so a policy failure never changes local states.
    pub(super) fn skips(&self, path: &NfcPath, kind: Kind) -> bool {
        self.config.is_ignored.matches(path, kind) || self.barred_from_reading(path)
    }

    /// Only a path rule bars a path. A device that may not read the folder at all, as before
    /// the folder is shared with it, gets its changes refused and kept unsent instead, so they
    /// are sent once the spec grants the folder.
    fn barred_from_reading(&self, path: &NfcPath) -> bool {
        let Some(authorizer) = &self.authorizer else {
            return false;
        };
        if !authorizer.reads_depend_on_path() {
            return false;
        }
        let me = Principal(self.me);
        let folder = Resource::Folder(self.config.folder.clone());
        let path = Resource::Path {
            folder: self.config.folder.clone(),
            path: path.as_str().to_owned(),
        };
        authorizer.check(&me, Action::Read, &folder) == Decision::Allow
            && authorizer.check(&me, Action::Read, &path) == Decision::Deny
    }

    /// A newly skipped path keeps its record; one no longer skipped is rescanned, so a missing
    /// file is pulled (after the name check) and never deleted (decision 52).
    pub(super) fn reevaluate_skipped(&mut self, out: &mut Vec<Command>) {
        let changed: Vec<(NfcPath, LocalState)> = self
            .index
            .iter()
            .filter_map(|(path, entry)| {
                let state = reevaluate(path, entry.local, |path| {
                    self.skips(path, entry.record.kind)
                });
                (state != entry.local).then(|| (path.clone(), state))
            })
            .collect();
        let mut unskipped = Vec::new();
        for (path, state) in changed {
            if state == LocalState::NeedsScan {
                unskipped.push(path.clone());
            }
            if let Some(entry) = self.index.get_mut(&path) {
                entry.local = state;
            }
        }
        if self.phase == Phase::Running && !unskipped.is_empty() {
            out.push(Command::Rescan(ScanScope::Paths(unskipped)));
        }
    }
}
