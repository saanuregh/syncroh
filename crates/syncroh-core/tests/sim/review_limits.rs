// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases that plan decisions 68 and 69 settle: records held unmerged at paths a device
//! does not hold yet, and the known limits the convergence check leaves out.

use crate::ops::Op;
use crate::review_clash::assert_clean;
use crate::spec::SpecChange;

use Op::*;

/// `sim_converges`, default seed at 16384 cases. `desk`'s epoch-1 batch 2 was held only by
/// `desk`, which then reset its index, and by `local`, which refused it as unauthorized and so
/// never kept it. `peer` and `nas` can never fill that gap, so they never accept `desk`'s batch 3
/// and their `a.txt` lacks one vector entry the others have (same content). A known limit
/// (plan decision 69) that `limits::behind_unfillable_gap` leaves out.
#[test]
fn batch_gap_nobody_can_fill_leaves_a_vector_behind() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Isolate { node: 2 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Delete { node: 0, name: 1 },
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        Write {
            node: 2,
            name: 0,
            content: 2,
        },
        Write {
            node: 2,
            name: 5,
            content: 1,
        },
        Delete { node: 0, name: 2 },
        Spec(SpecChange::ForbidD { node: 2 }),
        Heal,
        Chmod { node: 1, name: 0 },
        Run { steps: 5 },
        ResetIndex { node: 2 },
    ];
    assert_clean(2_157_147_347_542_339_322, &ops);
}

/// `sim_converges`, seed 424242 at 16384 cases. `nas` (receive-only) took `peer`'s raw `d/x.txt`
/// before `local`'s resolution and picked the other content by the mtime tie-break; once merged,
/// the content vectors are equal, so `local`'s resolution loses the same tie-break. `nas` never
/// publishes its choice, so it keeps other content under the version everyone else holds. A
/// known limit (plan decision 68) that `limits::unpublishable_result` leaves out.
#[test]
fn receive_only_resolution_is_never_published() {
    let ops = vec![
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 3,
            name: 0,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        ClashReplay {
            node: 2,
            content: 1,
        },
        Write {
            node: 2,
            name: 4,
            content: 26,
        },
        Heal,
        Write {
            node: 1,
            name: 6,
            content: 1,
        },
        Delete { node: 2, name: 1 },
        Delete { node: 3, name: 2 },
        Chmod { node: 0, name: 2 },
        Write {
            node: 2,
            name: 6,
            content: 26,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
    ];
    assert_clean(6_212_092_663_465_260_781, &ops);
}

/// `sim_never_loses_content`, seed 7 at 16384 cases. After its index reset, `peer` holds its own
/// replayed `b.txt` as a placeholder awaiting a scan. `local`'s concurrent edit loses to it and is
/// merged into its vector; `peer` holds neither file, so nobody keeps a copy. `peer`'s later edit
/// published a resolution covering `local`'s edit, and `local` trashed it. Now the edit waits
/// unmerged until `peer`'s scan, then merges against the file on disk and keeps its copy
/// (plan decision 68).
#[test]
fn merge_while_resyncing_absorbs_a_loser_without_a_copy() {
    let ops = vec![
        Write {
            node: 0,
            name: 7,
            content: 1,
        },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Unreadable { node: 2 },
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        Run { steps: 6 },
        Heal,
        Rename {
            node: 1,
            from: 0,
            to: 6,
        },
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Write {
            node: 0,
            name: 1,
            content: 14,
        },
        Delete { node: 0, name: 2 },
        Write {
            node: 1,
            name: 1,
            content: 15,
        },
        ClashReplay {
            node: 1,
            content: 1,
        },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Delete { node: 0, name: 2 },
        Delete { node: 0, name: 2 },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Run { steps: 0 },
    ];
    assert_clean(2_104_217_155_564_989_120, &ops);
}

/// `sim_never_loses_content`, seed 424242 at 16384 cases. The case above on `desk`: its own replayed
/// `b.txt` absorbed `local`'s concurrent edit, and `desk`'s later edit published a resolution
/// covering it. Settled the same way (plan decision 68).
#[test]
fn merge_while_resyncing_absorbs_a_loser_on_desk() {
    let ops = vec![
        Write {
            node: 0,
            name: 4,
            content: 18,
        },
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        Write {
            node: 0,
            name: 3,
            content: 13,
        },
        Write {
            node: 3,
            name: 4,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Heal,
        Cut { a: 3, b: 1 },
        Heal,
        Run { steps: 0 },
        Write {
            node: 3,
            name: 4,
            content: 1,
        },
        Write {
            node: 3,
            name: 5,
            content: 1,
        },
        Run { steps: 0 },
        Write {
            node: 1,
            name: 6,
            content: 13,
        },
        Write {
            node: 0,
            name: 1,
            content: 8,
        },
        Heal,
        ClashReplay {
            node: 2,
            content: 1,
        },
        ResetIndex { node: 2 },
        ResetIndex { node: 1 },
        Heal,
        Spec(SpecChange::ForbidD { node: 1 }),
        Unreadable { node: 0 },
        Write {
            node: 0,
            name: 4,
            content: 2,
        },
        ClashReplay {
            node: 2,
            content: 2,
        },
        Write {
            node: 3,
            name: 4,
            content: 1,
        },
        Run { steps: 0 },
    ];
    assert_clean(11_624_932_013_033_092_813, &ops);
}

/// `sim_converges`, seed 1 at 16384 cases, once `lost_content_folds_in_any_order` settled. `nas` (receive-only)
/// keeps retrying `d/x.txt`, whose content is lost, and to make its parent it turns the file `d`
/// into a directory record of its own with the file's version, the file kept as a conflict copy.
/// `nas` cannot publish that record, so it holds a directory where the others hold a file. A
/// known limit (plan decision 68) that `limits::unpublishable_result` leaves out.
#[test]
fn receive_only_parent_for_a_lost_child_is_never_published() {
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
            to: 8,
        },
        Unreadable { node: 0 },
    ];
    assert_clean(7_833_357_424_851_617_514, &ops);
}
