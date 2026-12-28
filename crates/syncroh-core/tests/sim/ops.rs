// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What happens to the cluster: user edits on each device, network faults, restarts and
//! index resets, as proptest-generated values that shrink.

use proptest::prelude::*;

use crate::fs::FsMode;
use crate::planner_support::*;
use crate::sim::{Faults, NodeSetup, Rng, Sim, content_hash, content_size};
use crate::spec::SpecChange;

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
    "l.txt",
    "d/l.txt",
];

/// Where in [`NAMES`] the names start that users also link. Files there get no exec bit, by
/// chmod or by a rename: a symlink that merges with a concurrent chmod takes the bit, and the
/// planner then asks storage to set it on the link, which fails (on any filesystem).
const LINKED: usize = 9;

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
    /// The user links the name to another one, in place of a file there.
    Link {
        node: usize,
        name: usize,
        target: usize,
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
        /// From the state stored before the node's last send instead of the latest.
        from_last_send: bool,
    },
    ResetIndex {
        node: usize,
    },
    Run {
        steps: u8,
    },
    /// A new spec, which each device learns at its own time.
    Spec(SpecChange),
    /// The directory `d` stops or starts being listable on `node`.
    Unreadable {
        node: usize,
    },
    /// Every node the delete guard paused restarts before its user confirms.
    RestartPaused,
    /// The user of every node the delete guard paused rejects its held deletes
    /// (`syncroh folder reject`) instead of confirming them.
    RejectPaused,
    /// On a case-insensitive node, the user writes `b.txt` and the index is reset, so the
    /// cluster's history of `B.txt` replays against a name that clashes with it.
    ClashReplay {
        node: usize,
        content: u16,
    },
    /// The user of `node` runs `syncroh folder override`; only a send-only node acts on it.
    Override {
        node: usize,
    },
    /// `node` signs and sends what it committed (M2 decision 3).
    Ack {
        node: usize,
    },
    /// `node`'s planner gets the acks it holds, and may compact and prune (M2 decision 2).
    Compact {
        node: usize,
    },
    /// `node` goes silent for `days`; past the spec's limit peers stop counting it (M2
    /// decision 4).
    Absent {
        node: usize,
        days: u64,
    },
    /// The user of `node` deletes every file at once, and the deletes reach its planner in
    /// `parts` scans within the delete guard's quiet period (M3 decision 22).
    SplitDelete {
        node: usize,
        parts: usize,
    },
}

/// `local` plain Linux, `peer` macOS-like (case-insensitive, NFD, coarse mtimes), `desk`
/// Windows-like (case-insensitive, Windows names, coarse mtimes, neither exec bits nor
/// symlinks), `nas` receive-only. Every scanner reports directory mtimes.
pub fn setups() -> Vec<NodeSetup> {
    let plain = FsMode {
        dir_mtimes: true,
        ..FsMode::default()
    };
    let device = |seed| Arc::new(key(seed, "device"));
    vec![
        NodeSetup {
            name: "local",
            key: World::new().local,
            mode: plain,
        },
        NodeSetup {
            name: "peer",
            key: device(3),
            mode: FsMode {
                case_insensitive: true,
                nfd: true,
                coarse_mtime: true,
                windows_names: false,
                no_exec_bit: false,
                no_symlinks: false,
                dir_mtimes: true,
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
                no_exec_bit: true,
                no_symlinks: true,
                dir_mtimes: true,
            },
        },
        NodeSetup {
            name: "nas",
            key: device(4),
            mode: plain,
        },
    ]
}

/// [`setups`], with the devices other than `local` on filesystems that have or lack exec bits
/// and symlinks as the seed says, so every mix of the two limits runs.
fn setups_with_limits(seed: u64) -> Vec<NodeSetup> {
    let mut setups = setups();
    let mut rng = Rng::new(!seed);
    for setup in &mut setups[1..] {
        setup.mode.no_exec_bit = rng.chance(500);
        setup.mode.no_symlinks = rng.chance(500);
    }
    setups
}

/// Which kinds of operation a run may contain.
#[derive(Clone, Copy, Debug)]
pub struct Mix {
    pub restarts: bool,
    pub resets: bool,
    pub spec_changes: bool,
}

fn writer() -> impl Strategy<Value = usize> {
    // Mostly the three writers; sometimes the receive-only `nas`.
    prop_oneof![6 => 0..3usize, 1 => Just(3usize)]
}

/// A device and a name whose file may get an exec bit.
fn mode_edit() -> impl Strategy<Value = (usize, usize)> {
    (writer(), 0..LINKED)
}

/// A device and a name to edit.
fn user_edit() -> impl Strategy<Value = (usize, usize)> {
    (writer(), 0..NAMES.len())
}

pub fn op(mix: Mix) -> impl Strategy<Value = Op> {
    let nodes = 0..4usize;
    prop_oneof![
        // Few enough contents that identical edits happen.
        10 => (user_edit(), 1..40u16)
            .prop_map(|((node, name), content)| Op::Write { node, name, content }),
        3 => (writer(), LINKED..NAMES.len(), 0..NAMES.len())
            .prop_map(|(node, name, target)| Op::Link { node, name, target }),
        3 => user_edit().prop_map(|(node, name)| Op::Delete { node, name }),
        2 => (mode_edit(), mode_edit())
            .prop_map(|((node, from), (_, to))| Op::Rename { node, from, to }),
        5 => mode_edit().prop_map(|(node, name)| Op::Chmod { node, name }),
        1 => nodes.clone().prop_map(|node| Op::Rescan { node }),
        2 => (nodes.clone(), nodes.clone()).prop_map(|(a, b)| Op::Cut { a, b }),
        1 => nodes.clone().prop_map(|node| Op::Isolate { node }),
        2 => Just(Op::Heal),
        // Proptest refuses zero weights, so a disabled kind becomes a rescan.
        2 => (nodes.clone(), any::<bool>()).prop_map(move |(node, from_last_send)| if mix.restarts {
            Op::Restart { node, from_last_send }
        } else {
            Op::Rescan { node }
        }),
        1 => nodes.prop_map(move |node| if mix.resets {
            Op::ResetIndex { node }
        } else {
            Op::Rescan { node }
        }),
        4 => (0..40u8).prop_map(|steps| Op::Run { steps }),
        2 => spec_change().prop_map(move |change| if mix.spec_changes {
            Op::Spec(change)
        } else {
            Op::Run { steps: 1 }
        }),
        1 => (0..4usize).prop_map(|node| Op::Unreadable { node }),
        1 => Just(if mix.restarts { Op::RestartPaused } else { Op::Heal }),
        1 => Just(Op::RejectPaused),
        1 => (1..3usize, 1..40u16).prop_map(move |(node, content)| if mix.resets {
            Op::ClashReplay { node, content }
        } else {
            Op::Write { node, name: name("b.txt"), content }
        }),
        1 => (0..4usize).prop_map(|node| Op::Override { node }),
        3 => (0..4usize).prop_map(|node| Op::Ack { node }),
        3 => (0..4usize).prop_map(|node| Op::Compact { node }),
        1 => (0..4usize, prop_oneof![Just(30u64), Just(120u64)])
            .prop_map(|(node, days)| Op::Absent { node, days }),
        1 => (writer(), 2..4usize).prop_map(|(node, parts)| Op::SplitDelete { node, parts }),
    ]
}

fn spec_change() -> impl Strategy<Value = SpecChange> {
    prop_oneof![
        3 => (0..4usize).prop_map(|node| SpecChange::ReceiveOnly { node }),
        3 => (0..4usize).prop_map(|node| SpecChange::ForbidD { node }),
        3 => (0..4usize).prop_map(|node| SpecChange::SendOnly { node }),
        1 => Just(SpecChange::Broken),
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

/// Builds the four-node cluster ([`setups_with_limits`]), applies `ops` with random work between them, then drains,
/// with every node on the starting spec (send-only nodes staying so) and every directory
/// listable again. Then each send-only node overrides, as its user would to bring the
/// cluster to its version (decision 20), and the cluster drains again.
pub fn run(seed: u64, ops: &[Op]) -> (Sim, bool) {
    let mut sim = Sim::new(
        seed,
        small_guard(),
        Faults::DEFAULT,
        setups_with_limits(seed),
    );
    sim.run_steps(20);
    for op in ops {
        apply(&mut sim, op);
        let steps = sim.rng.below(25);
        sim.run_steps(steps);
    }
    sim.end_spec_changes();
    for node in &mut sim.nodes {
        node.fs.all_readable();
    }
    let mut settled = sim.drain();
    for node in 0..sim.nodes.len() {
        if sim
            .spec_settings
            .send_only
            .contains(&sim.nodes[node].planner_me())
        {
            sim.handle(node, Event::Override);
        }
    }
    settled &= sim.drain();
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
        Op::Link { node, name, target } => {
            let fs = &mut sim.nodes[node].fs;
            let written = fs.user_symlink(NAMES[name], NAMES[target], now_ns);
            watch(sim, node, written);
        }
        Op::Delete { node, name } => {
            let gone = sim.nodes[node].fs.user_delete(NAMES[name], now_ns);
            watch(sim, node, gone);
        }
        Op::Rename { node, from, to } => {
            let published = sim.published.len();
            let moved = sim.nodes[node]
                .fs
                .user_rename(NAMES[from], NAMES[to], now_ns, published);
            if let Some((gone, written)) = moved {
                watch(sim, node, Some(gone));
                watch(sim, node, Some(written));
            }
        }
        Op::Chmod { node, name } => {
            let changed = sim.nodes[node].fs.user_chmod(NAMES[name]);
            watch(sim, node, changed);
        }
        Op::Rescan { node } => sim.queue_scan(node, ScanScope::Full),
        Op::Cut { a, b } => sim.cut(a, b),
        Op::Isolate { node } => sim.isolate(node),
        Op::Heal => sim.heal(),
        Op::Restart {
            node,
            from_last_send,
        } => {
            if from_last_send {
                sim.restart_from_last_send(node);
            } else {
                sim.restart(node);
            }
        }
        Op::ResetIndex { node } => sim.reset_index(node),
        Op::Run { steps } => sim.run_steps(u64::from(steps)),
        Op::Spec(change) => sim.change_spec(change),
        Op::Unreadable { node } => {
            sim.nodes[node].fs.toggle_unreadable("d");
            sim.queue_scan(node, ScanScope::Full);
        }
        Op::ClashReplay { node, content } => {
            let written = sim.nodes[node].fs.user_write(
                "b.txt",
                content_hash(content),
                content_size(content),
                now_ns,
            );
            watch(sim, node, written);
            sim.reset_index(node);
        }
        Op::RestartPaused => {
            for node in 0..sim.nodes.len() {
                if matches!(sim.nodes[node].paused, Some(PauseReason::DeleteGuard(_))) {
                    sim.restart(node);
                }
            }
        }
        Op::Override { node } => {
            sim.handle(node, Event::Override);
        }
        Op::Ack { node } => sim.send_ack(node),
        Op::Compact { node } => sim.feed_acks(node),
        Op::Absent { node, days } => sim.absent(node, days),
        Op::SplitDelete { node, parts } => sim.split_delete(node, parts),
        Op::RejectPaused => {
            for node in 0..sim.nodes.len() {
                if matches!(sim.nodes[node].paused, Some(PauseReason::DeleteGuard(_))) {
                    sim.nodes[node].paused = None;
                    sim.nodes[node].guard_hold = false;
                    sim.handle(node, Event::GuardRejected);
                }
            }
        }
    }
}
