// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases found once `ClashReplay` joined the operation mix: proptest runs they shrunk
//! to, kept as fixed cases so they still run after the operation mix changes.

use crate::check;
use crate::ops::{Op, run};
use crate::spec::SpecChange;

use Op::*;

/// Runs a shrunk case and asserts every simulator invariant.
pub(crate) fn assert_clean(seed: u64, ops: &[Op]) {
    let (sim, settled) = run(seed, ops);
    assert!(sim.violations.is_empty(), "{:#?}", sim.violations);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    broken.extend(check::storage_misuse(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_never_loses_content`, seed 33 at 1024 cases. `desk`'s user made `D/x.txt` while a
/// step creating `d/y.txt` was in flight. That step cannot land next to `D`, yet the name check
/// counted it, so the conflict copy of the user's losing file clashed and went to the trash.
/// A step in flight whose name cannot exist next to the disk now holds no name.
#[test]
fn desk_conflict_copy_survives_a_doomed_create() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Write {
            node: 1,
            name: 1,
            content: 1,
        },
        Spec(SpecChange::Broken),
        Delete { node: 0, name: 2 },
        Write {
            node: 2,
            name: 0,
            content: 1,
        },
        Cut { a: 0, b: 0 },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Heal,
        ResetIndex { node: 0 },
        Isolate { node: 2 },
        Write {
            node: 2,
            name: 6,
            content: 2,
        },
        RestartPaused,
        Write {
            node: 2,
            name: 7,
            content: 1,
        },
        Delete { node: 0, name: 4 },
        Delete { node: 0, name: 2 },
        Spec(SpecChange::ReceiveOnly { node: 3 }),
        Write {
            node: 0,
            name: 5,
            content: 3,
        },
        Write {
            node: 1,
            name: 6,
            content: 3,
        },
        Write {
            node: 0,
            name: 5,
            content: 3,
        },
    ];
    assert_clean(5_761_293_923_174_045_843, &ops);
}

/// `sim_converges`, seed 1 at 16384 cases. `desk`'s user overwrote and then deleted `d/x.txt`
/// after an index reset, so its published content is gone everywhere and the other nodes keep
/// that record pending (decision for C5). `desk`'s delete of `d` waits behind the live child,
/// so the check merges a directory's pending records when lost content waits below it.
#[test]
fn directory_delete_behind_lost_content_settles() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Write {
            node: 1,
            name: 4,
            content: 1,
        },
        Run { steps: 0 },
        Run { steps: 0 },
        Write {
            node: 1,
            name: 6,
            content: 2,
        },
        ResetIndex { node: 0 },
        Cut { a: 0, b: 1 },
        Delete { node: 0, name: 0 },
        Write {
            node: 2,
            name: 0,
            content: 1,
        },
        Heal,
        Rename {
            node: 0,
            from: 0,
            to: 0,
        },
        Write {
            node: 2,
            name: 4,
            content: 3,
        },
        ClashReplay {
            node: 2,
            content: 4,
        },
        Heal,
        Write {
            node: 2,
            name: 4,
            content: 1,
        },
        Delete { node: 2, name: 8 },
    ];
    assert_clean(7_586_652_564_490_456_758, &ops);
}

/// `sim_never_loses_content`, default seed at 16384 cases. Right after an index reset, `peer`'s
/// full scan finds its new `D/x.txt` where the cluster deleted `D`, while `local`'s `d` is to be
/// created. The index lists `D` as not on disk, so the name check let `d` take the name and
/// the user's file went to the trash, its conflict copy clashing. The paths steps expect to
/// find on disk now count as names there.
#[test]
fn conflict_copy_after_a_reset_sees_the_disk() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Delete { node: 0, name: 0 },
        ClashReplay {
            node: 2,
            content: 1,
        },
        Write {
            node: 3,
            name: 0,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Rename {
            node: 2,
            from: 1,
            to: 6,
        },
        Heal,
        ResetIndex { node: 1 },
        Write {
            node: 1,
            name: 8,
            content: 1,
        },
        ResetIndex { node: 3 },
        ResetIndex { node: 3 },
        ClashReplay {
            node: 1,
            content: 1,
        },
        Delete { node: 2, name: 8 },
        Write {
            node: 1,
            name: 8,
            content: 1,
        },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Heal,
        Rename {
            node: 2,
            from: 0,
            to: 0,
        },
        Delete { node: 0, name: 0 },
        Isolate { node: 1 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 1,
            name: 4,
            content: 2,
        },
        ClashReplay {
            node: 1,
            content: 3,
        },
    ];
    assert_clean(4_893_921_263_581_622_659, &ops);
}

/// `sim_never_loses_content`, seed 99 at 16384 cases. Another shape of the case above: `peer`'s
/// conflict copy under `D` clashed with a step in flight creating a name under `d` that could
/// not land, and the user's file went to the trash.
#[test]
fn peer_conflict_copy_survives_a_doomed_create() {
    let ops = vec![
        Spec(SpecChange::ReceiveOnly { node: 2 }),
        Run { steps: 0 },
        Run { steps: 0 },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        ClashReplay {
            node: 2,
            content: 1,
        },
        Write {
            node: 1,
            name: 6,
            content: 2,
        },
        Cut { a: 1, b: 1 },
        Write {
            node: 0,
            name: 7,
            content: 3,
        },
        Write {
            node: 2,
            name: 5,
            content: 4,
        },
        ClashReplay {
            node: 2,
            content: 4,
        },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 6,
            content: 5,
        },
        Delete { node: 0, name: 0 },
        Write {
            node: 2,
            name: 0,
            content: 1,
        },
        Delete { node: 2, name: 4 },
        Chmod { node: 2, name: 0 },
        Rescan { node: 2 },
        Isolate { node: 3 },
        Rescan { node: 0 },
    ];
    assert_clean(13_344_233_106_090_689_991, &ops);
}

/// `sim_converges`, seed 1 at 16384 cases. `desk`'s old `d/x.txt` is lost after its index reset,
/// so the nodes keep it pending behind `desk`'s new record (decision for C5). Folding the pending
/// records into each node's own index record gave different winners on different nodes, as
/// the conflict rules pick by mtime between concurrent records; the check now drops superseded
/// records and merges the rest in a fixed order.
#[test]
fn lost_content_folds_in_any_order() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Write {
            node: 1,
            name: 4,
            content: 5,
        },
        Run { steps: 0 },
        Run { steps: 0 },
        Write {
            node: 1,
            name: 7,
            content: 6,
        },
        Run { steps: 0 },
        Cut { a: 0, b: 0 },
        Rename {
            node: 0,
            from: 0,
            to: 0,
        },
        Write {
            node: 2,
            name: 0,
            content: 1,
        },
        Heal,
        Rename {
            node: 0,
            from: 0,
            to: 0,
        },
        Write {
            node: 2,
            name: 4,
            content: 7,
        },
        ClashReplay {
            node: 2,
            content: 1,
        },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Delete { node: 2, name: 8 },
        Rename {
            node: 2,
            from: 0,
            to: 4,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
    ];
    assert_clean(7_833_357_424_851_617_514, &ops);
}

/// `sim_converges`, seed 424242 at 16384 cases, with records held unmerged (plan decision 68).
/// After its index reset `peer` holds its own delete of `d/y.txt` as a placeholder, and a
/// concurrent delete arrives. Merging two deletes loses nothing, so only a conflict between two
/// live versions is held; a held delete would wait for a scan that never comes.
#[test]
fn concurrent_deletes_merge_on_a_placeholder() {
    let ops = vec![
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        Delete { node: 0, name: 2 },
        Chmod { node: 1, name: 1 },
        Rescan { node: 0 },
        Restart {
            node: 1,
            from_last_send: false,
        },
        Write {
            node: 1,
            name: 5,
            content: 1,
        },
        Write {
            node: 1,
            name: 1,
            content: 2,
        },
        RestartPaused,
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Write {
            node: 1,
            name: 6,
            content: 1,
        },
        Heal,
        Write {
            node: 0,
            name: 7,
            content: 6,
        },
        Unreadable { node: 2 },
        Delete { node: 2, name: 8 },
        Write {
            node: 0,
            name: 7,
            content: 1,
        },
        Write {
            node: 2,
            name: 4,
            content: 1,
        },
        Write {
            node: 1,
            name: 3,
            content: 1,
        },
        Restart {
            node: 1,
            from_last_send: true,
        },
        Delete { node: 0, name: 2 },
        Write {
            node: 2,
            name: 0,
            content: 1,
        },
        Spec(SpecChange::Broken),
        Run { steps: 4 },
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        ClashReplay {
            node: 1,
            content: 1,
        },
    ];
    assert_clean(5_968_306_274_294_601_864, &ops);
}
