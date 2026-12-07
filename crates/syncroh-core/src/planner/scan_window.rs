// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Steps that finish while a scan runs. The driver scans while steps run, so a step can finish
//! after the scan looked at its path and before the scan reports: the scan then shows the
//! path as it was before the step. Trusting that older view would turn a file just written
//! into a local delete, or an older version into a local edit. The driver takes a stamp when a
//! scan starts (`Planner::scan_started`) and returns it in `ScanResult::started`; paths whose
//! step finished after that stamp are left out of the scan and scanned again.

use std::collections::{BTreeMap, BTreeSet};

use super::{Planner, ScanResult};
use crate::paths::NfcPath;

#[derive(Debug, Default)]
pub(super) struct ScanWindow {
    clock: u64,
    finished: BTreeMap<NfcPath, u64>,
}

impl Planner {
    /// The stamp of a scan starting now, for its `ScanResult::started`.
    pub fn scan_started(&self) -> u64 {
        self.scan_window.clock
    }

    /// A step at `path` finished (applied or failed).
    pub(super) fn note_step_finished(&mut self, path: &NfcPath) {
        let window = &mut self.scan_window;
        window.clock += 1;
        window.finished.insert(path.clone(), window.clock);
    }

    /// The paths in `scan` whose step finished after the scan started. One scan runs at a
    /// time, so every later scan starts after this point and the record can be cleared.
    pub(super) fn finished_during(&mut self, scan: &ScanResult) -> BTreeSet<NfcPath> {
        let finished = std::mem::take(&mut self.scan_window.finished);
        let Some(started) = scan.started else {
            return BTreeSet::new();
        };
        finished
            .into_iter()
            .filter(|(path, at)| *at > started && scan.covers(path))
            .map(|(path, _)| path)
            .collect()
    }
}
