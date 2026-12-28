// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases found after local deletes started to be gathered for the delete guard (M3
//! decision 22).

use crate::check;
use crate::ops::Op::*;
use crate::ops::{Op, run};
use crate::review_clash::assert_clean;
use crate::spec::SpecChange;

/// [`assert_clean`], and every delete all nodes committed stays.
fn assert_clean_and_deleted(seed: u64, ops: &[Op]) {
    assert_clean(seed, ops);
    let (sim, _) = run(seed, ops);
    let broken = check::deleted_stays_deleted(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_vectors_monotonic`, default seed at 1024 cases. A part of a split delete found no new
/// delete, and the parts together took longer than the quiet period, so the first part was
/// judged and sent, as the rule says. The split delete op now scans all its parts within one
/// quiet period after the first.
#[test]
fn gather_split_delete_cafe() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Delete { node: 0, name: 0 },
        Write {
            node: 1,
            name: 3,
            content: 1,
        },
        Compact { node: 0 },
        Delete { node: 0, name: 0 },
        Rescan { node: 1 },
        Compact { node: 0 },
        Write {
            node: 2,
            name: 7,
            content: 1,
        },
        Absent { node: 1, days: 30 },
        Delete { node: 0, name: 0 },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Delete { node: 0, name: 4 },
        Heal,
        Cut { a: 2, b: 3 },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Run { steps: 0 },
        Delete { node: 0, name: 5 },
        SplitDelete { node: 0, parts: 3 },
    ];
    assert_clean(4_641_473_710_220_886_092, &ops);
}

/// `sim_never_loses_content`, default seed at 1024 cases; fails the same way before the
/// change. `desk` publishes `b.txt`, loses its index before any peer has the batch, then its
/// user renames `b.txt` to `café.txt`; the send-only `local` overrides and deletes `café.txt`.
/// The bytes went to the trash under the new name, which the check did not connect to the
/// published `b.txt`. It now counts a renamed version as replaced once its bytes are replaced
/// at the new name.
#[test]
fn gather_lost_b_after_reset() {
    let ops = vec![
        Absent { node: 2, days: 30 },
        Write {
            node: 2,
            name: 1,
            content: 1,
        },
        ResetIndex { node: 2 },
        Rename {
            node: 2,
            from: 1,
            to: 3,
        },
        Spec(SpecChange::SendOnly { node: 0 }),
    ];
    assert_clean(597_515_195_112_786_015, &ops);
}

/// `sim_deleted_stays_deleted`, default seed at 16384 cases; a plain delete in place of the
/// split one fails the same way before the change. `local`'s delete of `a.txt` reached `peer`
/// and `desk` only, then all three lost their indexes; `nas`, away past the absence limit,
/// still served the live record, so `a.txt` came back. No device held the delete any more, so
/// no pull could restore it; the check now leaves out deletes every holder lost this way.
#[test]
fn gather_deleted_stays_deleted_default() {
    let ops = vec![
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Absent { node: 3, days: 120 },
        SplitDelete { node: 0, parts: 2 },
        Spec(SpecChange::Broken),
        ClashReplay {
            node: 1,
            content: 1,
        },
        ResetIndex { node: 0 },
        ClashReplay {
            node: 2,
            content: 1,
        },
    ];
    assert_clean_and_deleted(16_303_772_318_924_843, &ops);
}

/// `sim_converges`, default seed at 16384 cases. `desk`'s delete of an older `b.txt` merged
/// into `local`'s newer version while `local`'s user's delete of it was pending, so `local`
/// fetched back forever the version its user deleted, which no device had. Records now wait while the
/// delete is gathered, and a merge into the deleted version keeps a held delete
/// (`keeps_local_delete`).
#[test]
fn gather_converges_default() {
    let ops = vec![
        Write {
            node: 0,
            name: 7,
            content: 1,
        },
        Heal,
        Compact { node: 0 },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Compact { node: 0 },
        Compact { node: 0 },
        Cut { a: 0, b: 0 },
        Heal,
        Write {
            node: 1,
            name: 5,
            content: 1,
        },
        ClashReplay {
            node: 1,
            content: 2,
        },
        Chmod { node: 3, name: 4 },
        ClashReplay {
            node: 1,
            content: 3,
        },
        Write {
            node: 2,
            name: 3,
            content: 4,
        },
        Rename {
            node: 0,
            from: 2,
            to: 0,
        },
        Restart {
            node: 1,
            from_last_send: false,
        },
        Write {
            node: 3,
            name: 2,
            content: 1,
        },
        Absent { node: 0, days: 30 },
        ClashReplay {
            node: 1,
            content: 4,
        },
        ResetIndex { node: 3 },
        Restart {
            node: 1,
            from_last_send: false,
        },
        Delete { node: 2, name: 1 },
        SplitDelete { node: 0, parts: 2 },
    ];
    assert_clean(3_247_375_459_669_027_885, &ops);
}

/// `sim_never_loses_content`, seed 77 at 16384 cases. `desk`'s edit of `b.txt` beat the
/// version `local`'s user had just deleted, while `local` held that delete. `local` published
/// the merge as a resolution, which told the others to drop that version as if `local` kept it
/// as a conflict copy, which it could not. It no longer publishes such a merge; the devices
/// that still hold the version resolve the conflict and keep it.
#[test]
fn gather_seed_77_content() {
    let ops = vec![
        Write {
            node: 2,
            name: 5,
            content: 1,
        },
        Cut { a: 2, b: 1 },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Write {
            node: 2,
            name: 1,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 8,
            content: 1,
        },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Restart {
            node: 1,
            from_last_send: false,
        },
        Write {
            node: 0,
            name: 1,
            content: 2,
        },
        Write {
            node: 2,
            name: 1,
            content: 3,
        },
        Cut { a: 2, b: 3 },
        SplitDelete { node: 0, parts: 2 },
        Write {
            node: 1,
            name: 8,
            content: 1,
        },
    ];
    assert_clean(7_868_494_555_176_583_012, &ops);
}

/// `sim_converges`, seed 77 at 16384 cases. While resyncing, `desk`'s own old record for
/// `D/x.txt` merged against the live version its user's gathered delete had removed, and
/// `desk` kept fetching content no device had. The record now waits for the gathered delete.
#[test]
fn gather_seed_77_converges() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Heal,
        Delete { node: 0, name: 0 },
        Cut { a: 1, b: 0 },
        Ack { node: 1 },
        ClashReplay {
            node: 2,
            content: 1,
        },
        Heal,
        Write {
            node: 1,
            name: 6,
            content: 1,
        },
        Rescan { node: 2 },
        Write {
            node: 2,
            name: 6,
            content: 2,
        },
        ClashReplay {
            node: 2,
            content: 3,
        },
        Chmod { node: 2, name: 1 },
        SplitDelete { node: 2, parts: 2 },
    ];
    assert_clean(15_998_433_354_552_695_206, &ops);
}

/// `sim_never_loses_content`, seed 77 at 16384 cases; fails the same way at 9be77be.
/// `desk` kept its own `D/x.txt` against two remote losers and fetched both as conflict
/// copies, but published the resolution once the first copy landed; the others then replaced
/// the second loser's version, and `desk`'s index reset dropped the copy still in flight. The
/// resolution now waits for every loser's copy at its path (`copy_done`).
#[test]
fn gather_seed_77_content_d() {
    let ops = vec![
        Write {
            node: 0,
            name: 6,
            content: 9,
        },
        Write {
            node: 1,
            name: 2,
            content: 20,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 1,
            name: 6,
            content: 1,
        },
        Write {
            node: 0,
            name: 7,
            content: 1,
        },
        Ack { node: 0 },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Compact { node: 0 },
        Delete { node: 0, name: 1 },
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        Write {
            node: 1,
            name: 4,
            content: 10,
        },
        Compact { node: 0 },
        Write {
            node: 0,
            name: 2,
            content: 11,
        },
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        ClashReplay {
            node: 2,
            content: 2,
        },
        Run { steps: 19 },
        ResetIndex { node: 2 },
    ];
    assert_clean(344_179_998_084_436_737, &ops);
}

/// `sim_converges`, seed 99 at 16384 cases. `nas` (receive-only) acknowledged `desk`'s delete
/// of `d` while `d` was still `NeedsScan` after an index reset, before its scan discovered
/// `d/x.txt` blocking the delete, and the writers dropped the tombstone in one phase while
/// `nas` still held it; when `peer` recreated `d`, `nas` kept an unsigned merge with the
/// pruned delete's vector. `NeedsScan` now stays uncommitted until scanned, and tombstones are
/// pruned in two phases via author compaction so non-publishers drop them before acknowledging
/// the base.
#[test]
fn gather_seed_99_converges() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Delete { node: 0, name: 0 },
        Write {
            node: 3,
            name: 5,
            content: 4,
        },
        Heal,
        Cut { a: 0, b: 2 },
        Write {
            node: 1,
            name: 5,
            content: 1,
        },
        Compact { node: 0 },
        Restart {
            node: 1,
            from_last_send: false,
        },
        Write {
            node: 0,
            name: 8,
            content: 1,
        },
        SplitDelete { node: 2, parts: 2 },
        Override { node: 0 },
        Ack { node: 0 },
        Isolate { node: 0 },
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Write {
            node: 1,
            name: 0,
            content: 1,
        },
        Write {
            node: 1,
            name: 4,
            content: 1,
        },
        Heal,
        Compact { node: 0 },
        Cut { a: 0, b: 0 },
        Override { node: 0 },
        ResetIndex { node: 3 },
    ];
    assert_clean(7_907_760_679_580_689_354, &ops);
}
