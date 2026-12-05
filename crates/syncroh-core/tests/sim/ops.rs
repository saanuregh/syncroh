// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What happens to the cluster: user edits on each device, network faults, restarts and
//! index resets, as proptest-generated values that shrink.

use proptest::prelude::*;

use crate::fs::FsMode;
use crate::planner_support::*;
use crate::sim::{Faults, NodeSetup, Sim, content_hash, content_size};

/// Names that collide by case (`b.txt`, `B.txt`; `d/x.txt`, `D/x.txt`) and normalization,
/// nest under a directory that can also be a file (`d`), and one name Windows cannot hold.
pub const NAMES: &[&str] = &[
    "a.txt",
    "b.txt",
    "B.txt",
    "café.txt",
    "d/x.txt",
    "d/y.txt",
    "D/x.txt",
    "aux.txt",
    "d",
];

/// The index of `text` in [`NAMES`].
pub fn name(text: &str) -> usize {
    NAMES.iter().position(|name| *name == text).unwrap()
}

#[derive(Clone, Debug)]
pub enum Op {
    Write {
        node: usize,
        name: usize,
        content: u16,
    },
    Delete {
        node: usize,
        name: usize,
    },
    /// A rename as a scanner sees it: a delete plus a create with the same content.
    Rename {
        node: usize,
        from: usize,
        to: usize,
    },
    Chmod {
        node: usize,
        name: usize,
    },
    Rescan {
        node: usize,
    },
    Cut {
        a: usize,
        b: usize,
    },
    Isolate {
        node: usize,
    },
    Heal,
    Restart {
        node: usize,
    },
    ResetIndex {
        node: usize,
    },
    Run {
        steps: u8,
    },
}

/// `local` plain Linux, `peer` macOS-like (case-insensitive, NFD, coarse mtimes), `desk`
/// Windows-like (case-insensitive, Windows names, coarse mtimes), `nas` receive-only.
///
/// Directory mtimes are hidden until the planner stops comparing them: with them on, every
/// directory is re-published forever (`bugs_disk::directory_mtime_is_republished_forever`).
pub fn setups() -> Vec<NodeSetup> {
    let device = |seed| Arc::new(key(seed, "device"));
    vec![
        NodeSetup {
            name: "local",
            key: World::new().local,
            mode: FsMode::default(),
        },
        NodeSetup {
            name: "peer",
            key: device(3),
            mode: FsMode {
                case_insensitive: true,
                nfd: true,
                coarse_mtime: true,
                windows_names: false,
                dir_mtimes: false,
            },
        },
        NodeSetup {
            name: "desk",
            key: device(7),
            mode: FsMode {
                case_insensitive: true,
                nfd: false,
                coarse_mtime: true,
                windows_names: true,
                dir_mtimes: false,
            },
        },
        NodeSetup {
            name: "nas",
            key: device(4),
            mode: FsMode::default(),
        },
    ]
}

/// Which kinds of operation a run may contain.
#[derive(Clone, Copy, Debug)]
pub struct Mix {
    pub restarts: bool,
    pub resets: bool,
}

fn writer() -> impl Strategy<Value = usize> {
    // Mostly the three writers; sometimes the receive-only `nas`.
    prop_oneof![6 => 0..3usize, 1 => Just(3usize)]
}

/// A device and a name to edit, avoiding two triggers of known bugs that would hide the rest:
/// - the receive-only `nas` writes only top-level names: its unsent file below `d` parks the
///   cluster's file `d` (`bugs_disk::unsent_child_blocks_cluster_file_forever`);
/// - nobody writes a file named `d` (deleting the directory `d` is fine): a file and a
///   directory `d` meet in steps that a concurrent record drops
///   (`bugs_merge::concurrent_record_drops_held_delete`) or that park their children
///   (`bugs_disk::child_of_file_turned_directory_stays_parked`).
fn user_edit(writes: bool) -> impl Strategy<Value = (usize, usize)> {
    (writer(), 0..NAMES.len()).prop_map(move |(node, name)| {
        let nested_on_nas = node == 3 && NAMES[name].contains('/');
        let file_d = writes && NAMES[name] == "d";
        if nested_on_nas || file_d {
            (node, 0)
        } else {
            (node, name)
        }
    })
}

pub fn op(mix: Mix) -> impl Strategy<Value = Op> {
    let nodes = 0..4usize;
    prop_oneof![
        // Few enough contents that identical edits happen, many enough that a step failing
        // because the user saved the waiting record's bytes stays rare (that hits
        // `bugs_merge::restart_mid_step_commits_unmerged_record`).
        10 => (user_edit(true), 1..40u16)
            .prop_map(|((node, name), content)| Op::Write { node, name, content }),
        3 => user_edit(false).prop_map(|(node, name)| Op::Delete { node, name }),
        2 => (user_edit(true), user_edit(true))
            .prop_map(|((node, from), (_, to))| Op::Rename { node, from, to }),
        2 => user_edit(true).prop_map(|(node, name)| Op::Chmod { node, name }),
        1 => nodes.clone().prop_map(|node| Op::Rescan { node }),
        2 => (nodes.clone(), nodes.clone()).prop_map(|(a, b)| Op::Cut { a, b }),
        1 => nodes.clone().prop_map(|node| Op::Isolate { node }),
        2 => Just(Op::Heal),
        // Proptest refuses zero weights, so a disabled kind becomes a rescan.
        2 => nodes.clone().prop_map(move |node| if mix.restarts {
            Op::Restart { node }
        } else {
            Op::Rescan { node }
        }),
        1 => nodes.prop_map(move |node| if mix.resets {
            Op::ResetIndex { node }
        } else {
            Op::Rescan { node }
        }),
        4 => (0..40u8).prop_map(|steps| Op::Run { steps }),
    ]
}

pub fn scenario(mix: Mix) -> impl Strategy<Value = (u64, Vec<Op>)> {
    (any::<u64>(), prop::collection::vec(op(mix), 1..30))
}

/// A guard small enough to trip in a folder of a few files.
pub fn small_guard() -> GuardSettings {
    GuardSettings {
        percent: 50,
        min_files: 3,
        window: Duration::from_secs(600),
    }
}

/// Builds the four-node cluster, applies `ops` with random work between them, then drains.
pub fn run(seed: u64, ops: &[Op]) -> (Sim, bool) {
    let mut sim = Sim::new(seed, small_guard(), Faults::DEFAULT, setups());
    sim.run_steps(20);
    for op in ops {
        apply(&mut sim, op);
        let steps = sim.rng.below(25);
        sim.run_steps(steps);
    }
    let settled = sim.drain();
    (sim, settled)
}

fn watch(sim: &mut Sim, node: usize, path: Option<NfcPath>) {
    // The watcher usually reports the change; otherwise the next full scan finds it.
    if let Some(path) = path
        && !sim.rng.chance(200)
    {
        sim.queue_scan(node, ScanScope::Paths(vec![path]));
    }
}

pub fn apply(sim: &mut Sim, op: &Op) {
    sim.advance(3_000);
    let now_ns = sim.now_ns();
    match *op {
        Op::Write {
            node,
            name,
            content,
        } => {
            let fs = &mut sim.nodes[node].fs;
            let written = fs.user_write(
                NAMES[name],
                content_hash(content),
                content_size(content),
                now_ns,
            );
            watch(sim, node, written);
        }
        Op::Delete { node, name } => {
            let gone = sim.nodes[node].fs.user_delete(NAMES[name], now_ns);
            watch(sim, node, gone);
        }
        Op::Rename { node, from, to } => {
            let fs = &mut sim.nodes[node].fs;
            let Some(crate::fs::Node::File { content, size, .. }) = fs.file(NAMES[from]).cloned()
            else {
                return;
            };
            if fs.file(NAMES[to]).is_some() {
                return;
            }
            let gone = fs.user_delete(NAMES[from], now_ns);
            fs.user_lost.retain(|lost| *lost != content);
            let written = fs.user_write(NAMES[to], content, size, now_ns);
            watch(sim, node, gone);
            watch(sim, node, written);
        }
        Op::Chmod { node, name } => {
            let changed = sim.nodes[node].fs.user_chmod(NAMES[name]);
            watch(sim, node, changed);
        }
        Op::Rescan { node } => sim.queue_scan(node, ScanScope::Full),
        Op::Cut { a, b } => sim.cut(a, b),
        Op::Isolate { node } => sim.isolate(node),
        Op::Heal => sim.heal(),
        // Only between steps: a restart with a step in flight trips
        // `bugs_merge::restart_mid_step_commits_unmerged_record`.
        Op::Restart { node } => {
            if sim.nodes[node].planner.state().pending.is_empty() {
                sim.restart(node);
            }
        }
        Op::ResetIndex { node } => sim.reset_index(node),
        Op::Run { steps } => sim.run_steps(u64::from(steps)),
    }
}
