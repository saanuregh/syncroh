// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases about leaving a delete guard pause: the lift once nothing is held, and rejecting
//! held deletes.

use crate::ops::Op::*;
use crate::review_clash::assert_clean;

/// `sim_vectors_monotonic`, seed 1 at 16384 cases. A newer edit replaced `desk`'s last held delete
/// and the pause lifted; the edit failed to apply, and the next scan sent the delete unconfirmed.
/// Only a scan that finds the held files back lifts the pause now.
#[test]
fn guard_lift_seed_1() {
    let ops = vec![
        Restart {
            node: 0,
            from_last_send: false,
        },
        Heal,
        Run { steps: 3 },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Write {
            node: 0,
            name: 3,
            content: 2,
        },
        Chmod { node: 0, name: 4 },
        Run { steps: 0 },
        Write {
            node: 1,
            name: 5,
            content: 1,
        },
        Write {
            node: 1,
            name: 4,
            content: 2,
        },
        Delete { node: 0, name: 5 },
        Delete { node: 2, name: 6 },
        Write {
            node: 0,
            name: 5,
            content: 3,
        },
        Rename {
            node: 0,
            from: 3,
            to: 0,
        },
        ResetIndex { node: 3 },
        RestartPaused,
        Cut { a: 2, b: 0 },
        Cut { a: 2, b: 1 },
        Write {
            node: 0,
            name: 0,
            content: 4,
        },
        Delete { node: 0, name: 4 },
        ResetIndex { node: 1 },
        Delete { node: 2, name: 8 },
        Delete { node: 2, name: 1 },
    ];
    assert_clean(15_716_821_541_813_252_069, &ops);
}

/// `sim_vectors_monotonic`, seed 7 at 16384 cases. `nas` may not write, so rejecting held
/// incoming deletes cannot publish its files again; it kept its live record while every other
/// node took the deletes. It now records the deletes and keeps its files as unsent changes.
#[test]
fn receive_only_reject_seed_7_vectors() {
    let ops = vec![
        Write {
            node: 1,
            name: 7,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Rename {
            node: 0,
            from: 0,
            to: 0,
        },
        Heal,
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Write {
            node: 0,
            name: 5,
            content: 1,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Run { steps: 4 },
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Unreadable { node: 1 },
        Rescan { node: 1 },
        Unreadable { node: 0 },
        Delete { node: 2, name: 8 },
        Restart {
            node: 3,
            from_last_send: false,
        },
        Run { steps: 8 },
        RejectPaused,
    ];
    assert_clean(876_970_531_179_834_782, &ops);
}

/// `sim_converges`, seed 7 at 16384 cases: the same rejection on `nas`.
#[test]
fn receive_only_reject_seed_7_converges() {
    let ops = vec![
        Write {
            node: 1,
            name: 3,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Delete { node: 0, name: 4 },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 2,
            name: 4,
            content: 1,
        },
        Write {
            node: 0,
            name: 5,
            content: 1,
        },
        Run { steps: 12 },
        Delete { node: 0, name: 0 },
        ClashReplay {
            node: 1,
            content: 1,
        },
        Rescan { node: 1 },
        RestartPaused,
        Delete { node: 0, name: 8 },
        Restart {
            node: 3,
            from_last_send: false,
        },
        RejectPaused,
    ];
    assert_clean(876_970_531_275_010_312, &ops);
}
