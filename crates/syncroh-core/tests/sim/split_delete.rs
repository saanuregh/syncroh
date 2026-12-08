// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One mass delete that reaches the planner as several scans, as when the watcher's debounce
//! splits an `rm -r` (M3 decision 22), and the check that no part of it goes out before the
//! delete guard sees the rest.

use crate::fs::Node as FsNode;
use crate::ops::{NAMES, small_guard};
use crate::planner_support::*;
use crate::sim::{Faults, Sim, content_hash, content_size};
use syncroh_core::planner::is_under;

impl Sim {
    /// The user of `node` deletes every name in [`crate::ops::NAMES`] at once, and the scans
    /// report the deletes in `parts` path scans, all within the guard's quiet period after the
    /// first (a part may find no delete), with no other work in between. None of these deletes
    /// may go out before the last scan: the guard must judge them together.
    pub fn split_delete(&mut self, node: usize, parts: usize) {
        // Deletes gathered before this one are judged first, so none of them comes due while
        // the parts are scanned.
        if let Some(wake) = self.nodes[node].planner.wake_at() {
            self.now = self.now.max(wake);
            self.handle(node, Event::Tick);
        }
        let now_ns = self.now_ns();
        let mut gone: Vec<NfcPath> = Vec::new();
        for name in NAMES {
            if let Some(path) = self.nodes[node].fs.user_delete(name, now_ns)
                && !gone.contains(&path)
            {
                gone.push(path);
            }
        }
        if gone.is_empty() {
            return;
        }
        let published = self.published.len();
        let parts = parts.max(1);
        let chunk = gone.len().div_ceil(parts);
        let gap_ms =
            u64::try_from(GATHER_QUIET.as_millis()).unwrap() / u64::try_from(parts).unwrap();
        for (index, paths) in gone.chunks(chunk).enumerate() {
            if index > 0 {
                self.now += Duration::from_millis(1 + self.rng.below(gap_ms - 1));
            }
            self.scan(node, ScanScope::Paths(paths.to_vec()));
        }
        let me = DeviceShort::of(&self.nodes[node].planner_me());
        let early: Vec<String> = self.published[published..]
            .iter()
            .filter(|record| {
                record.deleted
                    && record.modified_by == me
                    && record.content_version == record.version
                    && gone.iter().any(|path| is_under(&record.path, path))
            })
            .map(|record| record.path.to_string())
            .collect();
        if !early.is_empty() {
            let violation = format!(
                "[{}] {}: sent deletes of {early:?} before the rest of its split delete was scanned",
                self.steps, self.nodes[node].name
            );
            self.violations.push(violation);
        }
    }
}

/// Five files on `local`, deleted by one user action that reaches the planner in three scans:
/// the guard judges all of it together, pauses `local` and holds every delete, so no other
/// node loses a file. The parts alone (two deletes each) are under the small guard's threshold.
#[test]
fn split_mass_delete_pauses_the_whole_delete() {
    let names = ["a.txt", "b.txt", "café.txt", "d/x.txt", "d/y.txt"];
    for seed in 0..16 {
        let mut sim = Sim::new(seed, small_guard(), Faults::NONE, crate::ops::setups());
        let local = sim.node("local");
        for (index, name) in (1..).zip(names) {
            let now_ns = sim.now_ns();
            sim.nodes[local]
                .fs
                .user_write(name, content_hash(index), content_size(index), now_ns)
                .unwrap();
        }
        sim.queue_scan(local, ScanScope::Full);
        sim.settle();
        let deleted_before = sim.published.iter().filter(|record| record.deleted).count();

        sim.split_delete(local, 3);
        sim.settle();
        assert!(
            sim.violations.is_empty(),
            "seed {seed}: {:#?}",
            sim.violations
        );
        assert!(
            matches!(
                sim.nodes[local].paused,
                Some(PauseReason::DeleteGuard(DeleteSource::Local))
            ),
            "seed {seed}: {:?}",
            sim.nodes[local].paused
        );
        assert_eq!(
            sim.published.iter().filter(|record| record.deleted).count(),
            deleted_before,
            "seed {seed}: a delete went out"
        );
        assert!(sim.nodes[local].planner.held_deletes().count() >= names.len());
        for node in &sim.nodes {
            for name in names {
                assert!(
                    matches!(node.fs.file(name), Some(FsNode::File { .. })) || node.name == "local",
                    "seed {seed}: {} lost {name}",
                    node.name
                );
            }
        }
    }
}
