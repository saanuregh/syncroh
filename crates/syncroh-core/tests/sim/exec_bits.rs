// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A device whose filesystem has no exec bits never sets or clears one: it cannot have seen its
//! user do that. Checked as each record is sent, into [`Sim::violations`].

use crate::check;
use crate::ops::{Op, apply, name, setups};
use crate::planner_support::*;
use crate::sim::Sim;
use syncroh_core::index::VectorOrder;

/// What a published record says about its path's exec bit.
pub(crate) struct ExecBit {
    path: NfcPath,
    exec: bool,
    mode_version: VersionVector,
    /// A user's change of the bit, whose mode vector is its whole vector, unlike a merge's:
    /// merges of more than two bits depend on their order until a resolution settles them.
    by_user: bool,
    /// A device with exec bits sent it, or the path held no file: either may clear the bit.
    may_clear: bool,
}

impl Sim {
    /// Notes the exec bits of `records`, which `node` is sending. Where `node` has none, a file
    /// sent with the bit must include a user's change that set it, and one sent without must
    /// not, unless it also includes a later version that was allowed to clear it.
    pub(crate) fn check_exec_bits(&mut self, node: usize, records: &[FileRecord]) {
        let limited = self.nodes[node].fs.mode.no_exec_bit;
        for record in records {
            let is_file = record.kind == Kind::File;
            let sent = ExecBit {
                path: record.path.clone(),
                exec: record.exec,
                mode_version: record.mode_version.clone(),
                by_user: record.mode_version == record.version,
                may_clear: !limited || !is_file,
            };
            if limited && is_file && !record.deleted {
                let known: Vec<&ExecBit> = self
                    .exec_bits
                    .iter()
                    .filter(|known| {
                        known.path == sent.path && known.mode_version.seen_by(&sent.mode_version)
                    })
                    .collect();
                let cleared_after = |set: &ExecBit| {
                    known.iter().any(|later| {
                        later.may_clear
                            && !later.exec
                            && set.mode_version.compare(&later.mode_version) == VectorOrder::Lesser
                    })
                };
                let was_set = known
                    .iter()
                    .filter(|known| known.exec && known.by_user)
                    .any(|set| sent.exec || !cleared_after(set));
                if was_set != sent.exec {
                    self.violations.push(format!(
                        "[{}] {}: sent {} with exec={} at {:?}, which no device with exec bits did",
                        self.steps, self.nodes[node].name, sent.path, sent.exec, sent.mode_version
                    ));
                }
            }
            self.exec_bits.push(sent);
        }
    }
}

/// `desk`, which has no exec bits, edits a file `local` made executable: the edit reaches
/// everyone with the bit, and `local` can still clear it.
#[test]
fn an_edit_without_exec_bits_leaves_them_set() {
    let mut sim = Sim::strict(1, setups());
    let (local, desk) = (sim.node("local"), sim.node("desk"));
    let name = name("a.txt");
    let write = |node, content| Op::Write {
        node,
        name,
        content,
    };
    let chmod = Op::Chmod { node: local, name };
    for (op, exec) in [
        (write(local, 1), false),
        (chmod.clone(), true),
        (write(desk, 2), true),
        (chmod, false),
        (write(desk, 3), false),
    ] {
        apply(&mut sim, &op);
        assert!(sim.drain(), "{op:?}");
        for node in &sim.nodes {
            let record = &node.planner.entry(&path("a.txt")).unwrap().record;
            assert_eq!(record.exec, exec, "{} after {op:?}", node.name);
        }
        let mut broken = check::converged(&sim);
        broken.extend(sim.violations.iter().cloned());
        assert!(broken.is_empty(), "{op:?}: {broken:#?}");
    }
}
