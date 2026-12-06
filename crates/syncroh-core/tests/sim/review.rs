// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Scenarios from the full deep review of milestone 1: proptest runs it shrunk to, kept as
//! fixed cases so they still run after the operation mix changes (each was a false report by
//! a check, fixed in `check`), and findings replayed through the simulator.

use crate::fs::FsMode;
use crate::ops::{Op, run, small_guard};
use crate::planner_support::*;
use crate::sim::{Faults, Sim};
use crate::{check, setup, write_unseen};

use Op::*;

/// `sim_converges` at 16384 cases, proptest seeds 31337, 77 and 1. A node holds a record whose
/// content no device can serve any more (its users overwrote it), while a superseding record
/// waits for that content on another node; the node stopped asking once every member said the
/// content is gone. The waiting record stands for the node's own, so the nodes agree.
#[test]
fn record_waiting_for_lost_content_counts_as_the_nodes_record() {
    let cases: [(u64, Vec<Op>); 3] = [
        (
            17_848_914_568_602_819_068,
            vec![
                Write {
                    node: 1,
                    name: 7,
                    content: 1,
                },
                Cut { a: 0, b: 3 },
                Delete { node: 0, name: 7 },
                Run { steps: 0 },
                Cut { a: 2, b: 1 },
                Write {
                    node: 1,
                    name: 0,
                    content: 1,
                },
                Delete { node: 0, name: 0 },
                Cut { a: 1, b: 1 },
                Write {
                    node: 0,
                    name: 7,
                    content: 2,
                },
                Write {
                    node: 0,
                    name: 0,
                    content: 3,
                },
                Run { steps: 0 },
                ResetIndex { node: 0 },
                Write {
                    node: 0,
                    name: 7,
                    content: 3,
                },
            ],
        ),
        (
            17_804_700_946_686_848_129,
            vec![
                Delete { node: 0, name: 0 },
                Write {
                    node: 3,
                    name: 0,
                    content: 1,
                },
                Write {
                    node: 0,
                    name: 4,
                    content: 1,
                },
                ResetIndex { node: 1 },
                Write {
                    node: 3,
                    name: 0,
                    content: 1,
                },
                Write {
                    node: 0,
                    name: 8,
                    content: 1,
                },
                Isolate { node: 1 },
                Write {
                    node: 0,
                    name: 0,
                    content: 2,
                },
                Run { steps: 0 },
                Rescan { node: 0 },
                Write {
                    node: 1,
                    name: 6,
                    content: 3,
                },
                Delete { node: 0, name: 1 },
                Write {
                    node: 0,
                    name: 0,
                    content: 4,
                },
                Delete { node: 1, name: 4 },
                Heal,
                ResetIndex { node: 1 },
            ],
        ),
        (
            12_438_401_841_906_350_124,
            vec![
                Run { steps: 0 },
                Delete { node: 0, name: 0 },
                Write {
                    node: 0,
                    name: 1,
                    content: 1,
                },
                Write {
                    node: 0,
                    name: 2,
                    content: 1,
                },
                Write {
                    node: 0,
                    name: 1,
                    content: 1,
                },
                Isolate { node: 2 },
                Write {
                    node: 2,
                    name: 1,
                    content: 2,
                },
                Restart {
                    node: 1,
                    from_last_send: false,
                },
                Restart {
                    node: 1,
                    from_last_send: false,
                },
                Restart {
                    node: 0,
                    from_last_send: false,
                },
                Write {
                    node: 0,
                    name: 2,
                    content: 3,
                },
                Write {
                    node: 3,
                    name: 0,
                    content: 3,
                },
                Rename {
                    node: 2,
                    from: 1,
                    to: 4,
                },
                Write {
                    node: 2,
                    name: 4,
                    content: 1,
                },
                Write {
                    node: 0,
                    name: 2,
                    content: 3,
                },
                ResetIndex { node: 0 },
                Write {
                    node: 1,
                    name: 0,
                    content: 3,
                },
                Heal,
                ResetIndex { node: 2 },
            ],
        ),
    ];
    for (seed, ops) in cases {
        let (sim, settled) = run(seed, &ops);
        assert!(settled, "seed {seed}: never went quiet");
        let broken = check::converged(&sim);
        assert!(broken.is_empty(), "seed {seed}: {broken:#?}");
    }
}

/// `sim_never_loses_content`, proptest seed 1. A user destroyed every copy of a content; the
/// same content in a trash under another path made the check call it lost.
#[test]
fn same_content_in_another_paths_trash_keeps_a_user_loss_exempt() {
    let seed = 12_362_874_496_704_989_873;
    let ops = vec![
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 1,
            name: 3,
            content: 3,
        },
        Cut { a: 1, b: 0 },
        Write {
            node: 1,
            name: 7,
            content: 1,
        },
        ResetIndex { node: 3 },
        Write {
            node: 2,
            name: 1,
            content: 1,
        },
        Write {
            node: 0,
            name: 4,
            content: 2,
        },
        Write {
            node: 3,
            name: 7,
            content: 2,
        },
        Write {
            node: 2,
            name: 1,
            content: 2,
        },
        Write {
            node: 0,
            name: 0,
            content: 3,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Isolate { node: 2 },
        Write {
            node: 1,
            name: 0,
            content: 2,
        },
        Rename {
            node: 1,
            from: 7,
            to: 8,
        },
        Write {
            node: 1,
            name: 8,
            content: 2,
        },
        ResetIndex { node: 1 },
    ];
    let (sim, _) = run(seed, &ops);
    let mut broken = check::no_content_lost(&sim);
    broken.extend(check::storage_misuse(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_never_loses_content`, proptest seed 424242 (C13). `desk`, cut off, writes `d/y.txt`;
/// nobody receives that record before `desk` loses its index. Meanwhile `local` writes the
/// same bytes there and then deletes them. After the reset, `desk` finds its copy matches the
/// cluster's version, which the cluster deleted, so it goes to `desk`'s trash (decision 62).
/// The check saw `desk`'s record as a different version nobody replaced; the same bytes at the
/// same path were seen and deleted.
#[test]
fn same_bytes_deleted_by_another_device_count_as_replaced() {
    let seed = 3_799_533_190_090_132_262;
    let ops = vec![
        Isolate { node: 2 },
        Write {
            node: 2,
            name: 5,
            content: 11,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        ResetIndex { node: 2 },
        Write {
            node: 0,
            name: 5,
            content: 11,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Delete { node: 0, name: 5 },
    ];
    let (sim, _) = run(seed, &ops);
    let mut broken = check::no_content_lost(&sim);
    broken.extend(check::storage_misuse(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// C1 through the simulator. `local` deletes two of six files, which go out, then two more,
/// which trip the guard. It restarts before its user confirms: the restored planner reports
/// the pause again and no delete goes out until the user confirms.
#[test]
fn restart_while_the_guard_is_paused_lets_no_delete_out() {
    let names = ["f1", "f2", "f3", "f4", "f5", "f6"];
    for seed in 0..8 {
        let nodes = vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, FsMode::default()),
        ];
        let mut sim = Sim::new(seed, small_guard(), Faults::NONE, nodes);
        for (content, name) in (1..).zip(names) {
            write_unseen(&mut sim, 0, name, content);
        }
        sim.queue_scan(0, ScanScope::Full);
        assert!(sim.drain(), "seed {seed}: setup never settled");
        for batch in [&names[..2], &names[2..4]] {
            let now_ns = sim.now_ns();
            for name in batch {
                sim.nodes[0].fs.user_delete(name, now_ns);
            }
            sim.queue_scan(0, ScanScope::Full);
            sim.settle();
        }
        assert!(
            matches!(sim.nodes[0].paused, Some(PauseReason::DeleteGuard(_))),
            "seed {seed}: the guard did not trip"
        );
        sim.restart(0);
        sim.settle();
        assert!(
            matches!(sim.nodes[0].paused, Some(PauseReason::DeleteGuard(_))),
            "seed {seed}: the restart forgot the pause"
        );
        assert!(
            sim.violations.is_empty(),
            "seed {seed}: {:#?}",
            sim.violations
        );
        assert!(sim.drain(), "seed {seed}: never settled");
        let broken = check::converged(&sim);
        assert!(broken.is_empty(), "seed {seed}: {broken:#?}");
    }
}
