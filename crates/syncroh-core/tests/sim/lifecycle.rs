// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A node's process restarting from saved state, and losing its index (decision 62).

use crate::planner_support::*;
use crate::sim::Sim;

impl Sim {
    /// The node's process dies and starts again from its saved state; work in flight is lost.
    pub fn restart(&mut self, node: usize) {
        let state = self.nodes[node].planner.state();
        self.restart_from(node, state);
    }

    /// The node crashes and restarts from the state stored before its last send, the oldest
    /// the save contract allows; whatever it learned since is lost and comes back by pulling
    /// and rescanning.
    pub fn restart_from_last_send(&mut self, node: usize) {
        let Some(state) = self.nodes[node].saved.clone() else {
            return self.restart(node);
        };
        // The index, progress and acknowledgements may go back to what the saved state held
        // (a node acknowledges only saved state), and so may a guard pause taken after it.
        self.nodes[node].seen_versions.clear();
        self.nodes[node].seen_progress.clear();
        self.nodes[node].seen_committed.clear();
        self.forget_dropped(node);
        if state.guard.paused_by.is_none() {
            self.nodes[node].guard_hold = false;
        }
        self.restart_from(node, state);
    }

    /// The node's process dies and starts again from `state`; work in flight is lost. Whether
    /// the folder is paused is what the restored planner reports.
    pub fn restart_from(&mut self, node: usize, state: PlannerState) {
        let config = self.config(&self.nodes[node].fs, state.epoch);
        let key = self.nodes[node].key.clone();
        let spec = &self.specs[self.nodes[node].spec_version];
        let (planner, commands) = Planner::restore(config, key, spec, state);
        let entry = &mut self.nodes[node];
        entry.planner = planner;
        entry.incarnation += 1;
        entry.parked_fetches.clear();
        entry.paused = None;
        self.check_monotonic(node, false);
        self.route(node, commands);
    }

    /// The node loses its index database and starts a new epoch (decision 62).
    pub fn reset_index(&mut self, node: usize) {
        let epoch = self.nodes[node].planner.state().epoch + 1;
        let config = self.config(&self.nodes[node].fs, epoch);
        let key = self.nodes[node].key.clone();
        let planner = Planner::new(config, key, &self.specs[self.nodes[node].spec_version]);
        let entry = &mut self.nodes[node];
        entry.planner = planner;
        entry.incarnation += 1;
        entry.parked_fetches.clear();
        entry.paused = None;
        entry.guard_hold = false;
        entry.override_held.clear();
        entry.refused.clear();
        // The lost database took its saved state with it.
        entry.saved = None;
        entry.seen_versions.clear();
        entry.seen_progress.clear();
        entry.store.clear();
        self.forget_dropped(node);
        self.tombstones_lost_by(node);
        if let Some(acks) = self.history.acks.get_mut(node) {
            acks.clear();
        }
        self.handle(node, Event::IndexReset { epoch });
    }
}
