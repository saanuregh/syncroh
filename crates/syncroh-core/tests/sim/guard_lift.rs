// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases about a delete guard pause that lifts once nothing is held.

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
