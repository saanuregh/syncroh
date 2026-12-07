// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases from the simulator once it compacted and pruned (M2 task 8), each shrunk by
//! proptest and fixed.

use crate::check;
use crate::ops::{Op, run};
use crate::spec::SpecChange;

use Op::*;

/// `sim_converges`, seed 1 at 4096 cases. After `peer` compacted, its own index held its
/// record under the base's sequence and the others under the first one; the check compared
/// whole records. A re-signed copy is the same record now (`check::same_but_sequence`).
#[test]
fn base_copy_differs_only_in_sequence_seed_1() {
    let ops = vec![
        Heal,
        Compact { node: 0 },
        Write {
            node: 1,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 1,
            content: 38,
        },
        Spec(SpecChange::SendOnly { node: 0 }),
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
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
    ];
    let (sim, settled) = run(662_438_488_930_519_933, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_never_loses_content`, seed 7 at 4096 cases, and on the M2 task 7 build too. A
/// send-only `peer` reset its index and kept its unpublished `b.txt` under an empty version; a
/// chmod then published it as a mode change only, so the others replaced content 1 with
/// content 2 though no record said the content changed. The first publication of an
/// unpublished record now changes its content and mode vectors.
#[test]
fn unpublished_send_only_file_publishes_its_content_seed_7() {
    let ops = vec![
        Write {
            node: 1,
            name: 1,
            content: 1,
        },
        Spec(SpecChange::SendOnly { node: 1 }),
        Unreadable { node: 1 },
        ClashReplay {
            node: 1,
            content: 2,
        },
        Chmod { node: 1, name: 1 },
    ];
    let (sim, _) = run(5_121_010_162_153_007, &ops);
    let mut broken = check::no_content_lost(&sim);
    broken.extend(check::storage_misuse(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, seed 1 at 4096 cases, once devices compact after any superseded record.
/// `nas` (receive-only) still held `a.txt`'s tombstone, kept by its refused local edit, when
/// the others had pruned it and `local` created `a.txt` again; `nas` merged the two and could
/// not publish the merge. A refused local change no longer keeps a tombstone from pruning.
#[test]
fn receive_only_record_at_a_recreated_path_seed_1() {
    let ops = vec![
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Cut { a: 2, b: 0 },
        Write {
            node: 1,
            name: 0,
            content: 1,
        },
        Cut { a: 0, b: 3 },
        Delete { node: 0, name: 1 },
        Rename {
            node: 0,
            from: 0,
            to: 1,
        },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Write {
            node: 2,
            name: 7,
            content: 1,
        },
        Compact { node: 0 },
        Ack { node: 1 },
        Chmod { node: 3, name: 0 },
        Heal,
        Ack { node: 0 },
        Rename {
            node: 0,
            from: 0,
            to: 0,
        },
        Write {
            node: 3,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
    ];
    let (sim, settled) = run(8_824_831_505_325_073_561, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, default seed at 16384 cases. Send-only `local` reset its index and adopted
/// its own `aux.txt` record by identical content, keeping the disk's mtime; its base then did
/// not see the record as its own and left it out, so the others dropped `aux.txt` as an
/// orphan. A record is this device's own while its version is the one it signed.
#[test]
fn adopted_own_record_stays_in_the_base_default_seed() {
    let ops = vec![
        Delete { node: 0, name: 0 },
        Spec(SpecChange::SendOnly { node: 0 }),
        Run { steps: 0 },
        Delete { node: 0, name: 0 },
        Restart {
            node: 0,
            from_last_send: false,
        },
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        ClashReplay {
            node: 2,
            content: 2,
        },
        Cut { a: 0, b: 1 },
        Override { node: 0 },
        Write {
            node: 0,
            name: 7,
            content: 22,
        },
        Cut { a: 0, b: 0 },
        Write {
            node: 0,
            name: 7,
            content: 22,
        },
        ResetIndex { node: 0 },
    ];
    let (sim, settled) = run(8_959_953_197_119_263_151, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_never_loses_content`, `sim_vectors_monotonic` and `sim_deleted_stays_deleted`, seed 1
/// at 16384 cases: work never ran out.
#[test]
fn livelock_seed_1() {
    let ops = vec![
        Run { steps: 0 },
        Ack { node: 0 },
        Ack { node: 0 },
        Delete { node: 0, name: 0 },
        Write {
            node: 0,
            name: 7,
            content: 1,
        },
        Write {
            node: 0,
            name: 5,
            content: 4,
        },
        Write {
            node: 0,
            name: 3,
            content: 5,
        },
        Write {
            node: 0,
            name: 3,
            content: 1,
        },
        Ack { node: 1 },
        Absent { node: 0, days: 30 },
        Heal,
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Heal,
        Write {
            node: 0,
            name: 8,
            content: 1,
        },
        Write {
            node: 1,
            name: 5,
            content: 2,
        },
        Write {
            node: 0,
            name: 5,
            content: 3,
        },
        Write {
            node: 2,
            name: 5,
            content: 5,
        },
        Rename {
            node: 0,
            from: 0,
            to: 3,
        },
        Run { steps: 5 },
        Spec(SpecChange::ForbidD { node: 2 }),
        Isolate { node: 0 },
        Heal,
        Write {
            node: 0,
            name: 0,
            content: 3,
        },
    ];
    let (sim, settled) = run(5_627_920_021_473_115_005, &ops);
    assert!(settled, "never went quiet");
    let mut broken = check::no_content_lost(&sim);
    broken.extend(check::deleted_stays_deleted(&sim));
    broken.extend(sim.violations.iter().cloned());
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, seed 1 at 16384 cases: `local`'s directory `d` kept other counters.
#[test]
fn directory_vector_after_reset_seed_1() {
    let ops = vec![
        Write {
            node: 1,
            name: 4,
            content: 1,
        },
        Delete { node: 0, name: 0 },
        Write {
            node: 1,
            name: 0,
            content: 2,
        },
        Rename {
            node: 0,
            from: 0,
            to: 0,
        },
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Delete { node: 0, name: 1 },
        Delete { node: 0, name: 8 },
        Write {
            node: 0,
            name: 4,
            content: 1,
        },
        ResetIndex { node: 0 },
        Cut { a: 0, b: 0 },
    ];
    let (sim, settled) = run(3_799_537_029_609_771_464, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, seed 1 at 16384 cases. `nas` (receive-only) kept `d/y.txt`'s pruned
/// tombstone under its refused local edit, merged it into `local`'s later record, and so saw
/// `desk`'s next delete, signed without those counters, as concurrent and kept the file.
#[test]
fn receive_only_edit_after_a_send_only_delete_seed_1() {
    let ops = vec![
        ResetIndex { node: 0 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 0,
            content: 2,
        },
        Unreadable { node: 0 },
        Write {
            node: 0,
            name: 6,
            content: 1,
        },
        Ack { node: 0 },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 5,
            content: 1,
        },
        Write {
            node: 1,
            name: 5,
            content: 1,
        },
        Run { steps: 0 },
        Spec(SpecChange::SendOnly { node: 2 }),
        Run { steps: 0 },
        Delete { node: 2, name: 5 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 3,
            name: 5,
            content: 1,
        },
    ];
    let (sim, settled) = run(821_852_588_596_131_690, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, seed 77 at 16384 cases. `desk` reset its index and compacted while its
/// own `D/x.txt`, pulled back from its old epoch, was still failing to apply; the base left
/// it out and the others dropped it as an orphan. Compaction now waits while an own record
/// the index neither holds nor supersedes sits at a busy path.
#[test]
fn compaction_waits_for_an_own_record_still_applying_seed_77() {
    let ops = vec![
        Run { steps: 0 },
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        Write {
            node: 2,
            name: 4,
            content: 2,
        },
        Write {
            node: 1,
            name: 4,
            content: 3,
        },
        Restart {
            node: 2,
            from_last_send: false,
        },
        Write {
            node: 3,
            name: 0,
            content: 1,
        },
        ClashReplay {
            node: 2,
            content: 3,
        },
        Delete { node: 0, name: 0 },
        Write {
            node: 0,
            name: 3,
            content: 4,
        },
        Write {
            node: 2,
            name: 1,
            content: 3,
        },
    ];
    let (sim, settled) = run(3_243_812_260_713_838_578, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_never_loses_content`, seed 77 at 16384 cases, also with compaction off: `local`'s
/// user deleted `d`, and with it `peer`'s conflict copy, which the others then trashed. The
/// check now counts content as replaced when a later change at its conflict copy's path
/// replaces it, as it already did at its own path.
#[test]
fn a_deleted_conflict_copy_replaced_its_content_seed_77() {
    let ops = vec![
        RestartPaused,
        Write {
            node: 0,
            name: 1,
            content: 1,
        },
        Ack { node: 3 },
        Heal,
        Write {
            node: 0,
            name: 4,
            content: 2,
        },
        Delete { node: 0, name: 2 },
        Write {
            node: 2,
            name: 0,
            content: 3,
        },
        Absent { node: 1, days: 30 },
        Write {
            node: 3,
            name: 4,
            content: 1,
        },
        Run { steps: 0 },
        Run { steps: 0 },
        Run { steps: 0 },
        Write {
            node: 0,
            name: 8,
            content: 1,
        },
        Heal,
        Rename {
            node: 0,
            from: 4,
            to: 7,
        },
        Write {
            node: 1,
            name: 5,
            content: 4,
        },
        Absent { node: 3, days: 30 },
        Write {
            node: 2,
            name: 5,
            content: 1,
        },
        Ack { node: 0 },
        Cut { a: 0, b: 0 },
        Run { steps: 29 },
        Compact { node: 0 },
        Run { steps: 0 },
        RestartPaused,
        Restart {
            node: 2,
            from_last_send: false,
        },
        Delete { node: 0, name: 8 },
    ];
    let (sim, _) = run(10_386_725_258_420_825_324, &ops);
    let mut broken = check::no_content_lost(&sim);
    broken.extend(check::storage_misuse(&sim));
    assert!(broken.is_empty(), "{broken:#?}");
}

/// `sim_converges`, seed 99 at 16384 cases, and on the M2 task 7 build too. `peer`'s override
/// deleted `D`, which send-only `local` and `desk` hold back and receive-only `nas` keeps as a
/// directory with the delete's version, since its unsent conflict copy is inside. The
/// decision 67 limit compared `nas` with the held-back nodes too; it now leaves them out, as
/// the check itself does.
#[test]
fn send_only_directory_seed_99() {
    let ops = vec![
        Unreadable { node: 2 },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Spec(SpecChange::SendOnly { node: 1 }),
        Write {
            node: 0,
            name: 0,
            content: 1,
        },
        Write {
            node: 2,
            name: 6,
            content: 1,
        },
        Cut { a: 0, b: 0 },
        Spec(SpecChange::SendOnly { node: 0 }),
        Spec(SpecChange::SendOnly { node: 2 }),
        Write {
            node: 0,
            name: 6,
            content: 2,
        },
    ];
    let (sim, settled) = run(9_565_418_488_866_668_509, &ops);
    assert!(settled, "never went quiet");
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}
