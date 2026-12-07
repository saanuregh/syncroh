// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases the narrower override, absence and revocation exemptions exposed.

use crate::ops::Op::*;
use crate::review_clash::assert_clean;
use crate::spec::SpecChange;

/// `sim_never_loses_content`, seed 1 at 4096 cases; a checker gap, not a planner bug. `local`
/// wrote the same bytes at `a.txt` twice, so the conflict copy of the later record carries the
/// earlier record's name (decision 13), and `desk`'s final override deleted that copy. The
/// override exemption now matches the copy names of every record with those bytes there.
#[test]
fn send_only_override_seed_1() {
    let ops = vec![
        Restart {
            node: 0,
            from_last_send: false,
        },
        Isolate { node: 0 },
        Rescan { node: 0 },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 2,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Ack { node: 1 },
        Ack { node: 1 },
        Ack { node: 0 },
        Ack { node: 1 },
        Unreadable { node: 0 },
        Spec(SpecChange::SendOnly { node: 2 }),
        Write {
            node: 2,
            name: 8,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Heal,
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Cut { a: 0, b: 0 },
        Heal,
        Write {
            node: 0,
            name: 0,
            content: 15,
        },
        Write {
            node: 2,
            name: 0,
            content: 16,
        },
        Write {
            node: 0,
            name: 0,
            content: 15,
        },
        Run { steps: 0 },
    ];
    assert_clean(13_732_021_149_224_502_392, &ops);
}
