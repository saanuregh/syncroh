// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases that involve `ForbidD` specs or lost content: proptest runs they shrunk to,
//! kept as fixed cases so they still run after the operation mix changes.

use crate::check;
use crate::ops::{Op, run};
use crate::spec::SpecChange;

use Op::*;

/// `sim_converges`, seed 22 at 1024 cases. `peer`'s `aux.txt` wins a conflict, but its user
/// deleted it after an index reset, so no device holds that content. `nas` holds `local`'s
/// losing record behind the winner's fetch. Both records wait for the lost content (decision
/// for C5), so the check merges every pending record at such a path.
#[test]
fn record_behind_lost_content_stays_pending_without_breaking_agreement() {
    let ops = vec![
        RestartPaused,
        Heal,
        Write {
            node: 1,
            name: 6,
            content: 2,
        },
        Write {
            node: 2,
            name: 0,
            content: 3,
        },
        Heal,
        Heal,
        Write {
            node: 2,
            name: 3,
            content: 2,
        },
        ResetIndex { node: 2 },
        Heal,
        Heal,
        Write {
            node: 0,
            name: 1,
            content: 2,
        },
        Write {
            node: 0,
            name: 7,
            content: 2,
        },
        Write {
            node: 2,
            name: 4,
            content: 2,
        },
        Delete { node: 1, name: 0 },
        Delete { node: 0, name: 2 },
        Write {
            node: 1,
            name: 7,
            content: 1,
        },
        Write {
            node: 0,
            name: 4,
            content: 2,
        },
        Write {
            node: 0,
            name: 8,
            content: 1,
        },
        Delete { node: 3, name: 0 },
        Heal,
        Spec(SpecChange::ForbidD { node: 0 }),
        Write {
            node: 0,
            name: 0,
            content: 2,
        },
        ResetIndex { node: 1 },
        Delete { node: 1, name: 7 },
    ];
    let (sim, settled) = run(1391040524391883113, &ops);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, default seed at 16384 cases. As above for `d/y.txt`; the saved planner
/// state listed its pending records in the order they last moved between waiting and failed,
/// so the state changed on every retry and the run never went quiet.
#[test]
fn records_behind_lost_content_settle() {
    let ops = vec![
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Write {
            node: 1,
            name: 5,
            content: 1,
        },
        Spec(SpecChange::ForbidD { node: 3 }),
        Heal,
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 1,
            content: 8,
        },
        Unreadable { node: 1 },
        Heal,
        Write {
            node: 3,
            name: 0,
            content: 1,
        },
        Write {
            node: 2,
            name: 1,
            content: 3,
        },
        Delete { node: 1, name: 0 },
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Write {
            node: 0,
            name: 1,
            content: 3,
        },
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Write {
            node: 2,
            name: 7,
            content: 1,
        },
        Chmod { node: 0, name: 2 },
        Write {
            node: 0,
            name: 1,
            content: 2,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 2,
            name: 5,
            content: 4,
        },
        ResetIndex { node: 2 },
        Delete { node: 2, name: 8 },
    ];
    let (sim, settled) = run(9021978724342679778, &ops);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_never_loses_content`, seed 1 at 16384 cases. `peer` renamed `café.txt` to `d/x.txt`
/// and later deleted `d` with the conflict copy inside. `desk` had held the same bytes as the
/// old `café.txt`, trashed under that path when `peer` deleted it, so not every holder lost the
/// content to its own user, and the check called a user's deletion a loss.
#[test]
fn user_loss_of_a_renamed_file_is_exempt() {
    let ops = vec![
        Heal,
        Spec(SpecChange::ForbidD { node: 2 }),
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        Heal,
        Restart {
            node: 2,
            from_last_send: false,
        },
        Delete { node: 0, name: 0 },
        Write {
            node: 1,
            name: 3,
            content: 2,
        },
        Delete { node: 3, name: 0 },
        Write {
            node: 1,
            name: 8,
            content: 1,
        },
        Write {
            node: 0,
            name: 4,
            content: 3,
        },
        Write {
            node: 1,
            name: 4,
            content: 1,
        },
        Isolate { node: 1 },
        Delete { node: 0, name: 0 },
        Run { steps: 0 },
        Run { steps: 0 },
        Delete { node: 1, name: 8 },
        Delete { node: 0, name: 0 },
        Rename {
            node: 1,
            from: 3,
            to: 4,
        },
        Delete { node: 1, name: 8 },
        Write {
            node: 0,
            name: 3,
            content: 3,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 0,
            content: 3,
        },
        Write {
            node: 0,
            name: 0,
            content: 3,
        },
        Write {
            node: 0,
            name: 0,
            content: 3,
        },
        Unreadable { node: 0 },
    ];
    let (sim, settled) = run(6967187173445963185, &ops);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, seed 31337 at 16384 cases. `nas`, after an index reset, merged `desk`'s
/// directory `d` under a spec that forbids `desk` to write `d*`, so the planner's fail-closed
/// rule (decision 50, `Planner::resolve`) let `local`'s file `d` win. Once the spec allows
/// `desk` again, the refetched records merge as already seen, so `nas` keeps a file record
/// over a directory on disk. A design limit; the disk check leaves revoked paths out.
#[test]
fn merge_under_a_revoking_spec_is_left_out() {
    let ops = vec![
        Cut { a: 1, b: 1 },
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Write {
            node: 2,
            name: 4,
            content: 1,
        },
        Write {
            node: 1,
            name: 1,
            content: 1,
        },
        Write {
            node: 1,
            name: 0,
            content: 1,
        },
        Write {
            node: 1,
            name: 0,
            content: 2,
        },
        Chmod { node: 0, name: 3 },
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        Chmod { node: 0, name: 4 },
        Write {
            node: 0,
            name: 8,
            content: 3,
        },
        Write {
            node: 1,
            name: 0,
            content: 4,
        },
        Write {
            node: 2,
            name: 7,
            content: 1,
        },
        Run { steps: 1 },
        Spec(SpecChange::ForbidD { node: 2 }),
        ResetIndex { node: 3 },
    ];
    let (sim, settled) = run(9945423279843972205, &ops);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, default seed at 16384 cases. After an index reset, `peer` replays `local`'s
/// old `B.txt`, which wins over `peer`'s own delete, but `peer`'s `b.txt` rules the name out
/// (decision 18). `peer` cannot publish that merge (decision 64), so keeping it would leave a
/// winner only `peer` knows, which `local`'s later delete never supersedes. Now `peer` keeps
/// its own delete and holds `local`'s old record unmerged, so the later delete supersedes it
/// (plan decision 68).
#[test]
fn unheld_merge_under_a_case_clash_is_not_kept() {
    let ops = vec![
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Heal,
        Write {
            node: 0,
            name: 1,
            content: 6,
        },
        Write {
            node: 0,
            name: 5,
            content: 1,
        },
        Delete { node: 1, name: 0 },
        Write {
            node: 0,
            name: 2,
            content: 2,
        },
        Unreadable { node: 1 },
        Restart {
            node: 3,
            from_last_send: false,
        },
        Delete { node: 0, name: 3 },
        Delete { node: 0, name: 3 },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Delete { node: 1, name: 1 },
        Write {
            node: 2,
            name: 4,
            content: 1,
        },
        Write {
            node: 3,
            name: 0,
            content: 1,
        },
        Delete { node: 0, name: 2 },
        Write {
            node: 0,
            name: 3,
            content: 3,
        },
        Unreadable { node: 2 },
        Spec(SpecChange::Broken),
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Restart {
            node: 1,
            from_last_send: false,
        },
        Restart {
            node: 2,
            from_last_send: true,
        },
        Run { steps: 0 },
        ResetIndex { node: 3 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        ResetIndex { node: 1 },
    ];
    let (sim, settled) = run(16_653_290_061_382_874_298, &ops);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_vectors_monotonic` at the default case count, found by `ClashReplay`. `peer` deleted
/// `b.txt`, then `desk`'s concurrent `b.txt` won, but `peer`'s `B.txt` rules the name out.
/// The name check keeps the merged winner: storing the incoming record unmerged would take
/// `peer`'s own counter backwards, and dropping it would forget `desk`'s record.
#[test]
fn unheld_merge_under_a_case_clash_keeps_the_own_record() {
    let ops = vec![
        Heal,
        Write {
            node: 1,
            name: 1,
            content: 1,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        ClashReplay {
            node: 2,
            content: 1,
        },
        ClashReplay {
            node: 2,
            content: 4,
        },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Unreadable { node: 2 },
        Spec(SpecChange::Broken),
        ClashReplay {
            node: 1,
            content: 2,
        },
        Cut { a: 0, b: 0 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 2,
            name: 1,
            content: 2,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Rescan { node: 0 },
        Write {
            node: 0,
            name: 2,
            content: 1,
        },
        Delete { node: 0, name: 3 },
        Delete { node: 1, name: 1 },
        Cut { a: 0, b: 0 },
        Delete { node: 0, name: 3 },
        ResetIndex { node: 3 },
        Run { steps: 0 },
    ];
    let (sim, settled) = run(1_430_963_369_912_955_168, &ops);
    assert!(sim.violations.is_empty(), "{:#?}", sim.violations);
    assert!(settled, "never went quiet");
    let mut broken = check::converged(&sim);
    broken.extend(check::no_content_lost(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}
