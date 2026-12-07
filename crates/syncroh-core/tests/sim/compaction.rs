// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compaction, tombstone pruning and absence (M2 decisions 2 to 6) in fixed scenarios, so the
//! proptests' new operations are known to reach them.

use crate::planner_support::*;
use crate::sim::{Faults, Sim};
use crate::{check, ops, write_and_scan};

/// `local` writes `x.txt` and `y.txt`, edits `y.txt` three times and deletes `x.txt`; the
/// cluster drains, which exchanges acks.
fn deleted_and_compacted(seed: u64) -> Sim {
    let mut sim = Sim::new(seed, GuardSettings::default(), Faults::NONE, ops::setups());
    let local = sim.node("local");
    write_and_scan(&mut sim, local, "x.txt", 1);
    write_and_scan(&mut sim, local, "y.txt", 2);
    assert!(sim.drain(), "seed {seed}: setup never settled");
    for content in 3..6 {
        sim.advance(3_000);
        write_and_scan(&mut sim, local, "y.txt", content);
        sim.settle();
    }
    let now_ns = sim.now_ns();
    sim.nodes[local].fs.user_delete("x.txt", now_ns);
    sim.queue_scan(local, ScanScope::Full);
    assert!(sim.drain(), "seed {seed}: never settled after the delete");
    sim
}

#[test]
fn a_compacted_delete_is_pruned_everywhere_and_a_new_node_gets_the_current_files() {
    for seed in 0..8 {
        let mut sim = deleted_and_compacted(seed);
        let local = sim.node("local");
        assert!(
            sim.nodes[local].planner.epoch() > 1,
            "seed {seed}: local never compacted"
        );
        let x = path("x.txt");
        for node in &sim.nodes {
            assert!(
                node.planner.entry(&x).is_none(),
                "seed {seed}: {} kept the tombstone of x.txt",
                node.name
            );
        }
        let served: usize = sim
            .nodes
            .iter()
            .flat_map(|node| &node.store)
            .filter(|batch| {
                batch
                    .records
                    .iter()
                    .any(|record| record.path == x && !record.deleted)
            })
            .count();
        assert_eq!(
            served, 0,
            "seed {seed}: a store still serves the live x.txt"
        );

        let peer = sim.node("peer");
        sim.reset_index(peer);
        assert!(sim.drain(), "seed {seed}: the reset never settled");
        assert!(sim.nodes[peer].planner.entry(&x).is_none(), "seed {seed}");
        assert!(sim.nodes[peer].fs.file("x.txt").is_none(), "seed {seed}");
        let y = sim.nodes[peer].planner.entry(&path("y.txt")).unwrap();
        assert_eq!(
            y.record.content,
            Some(crate::sim::content_hash(5)),
            "seed {seed}"
        );
        let broken: Vec<String> = check::converged(&sim)
            .into_iter()
            .chain(check::deleted_stays_deleted(&sim))
            .chain(check::no_content_lost(&sim))
            .chain(sim.violations.iter().cloned())
            .collect();
        assert!(broken.is_empty(), "seed {seed}: {broken:#?}");
    }
}

/// `desk` is away for 120 days, past the 90-day limit, holding `x.txt`. Meanwhile the others
/// delete it, compact and prune the tombstone. When `desk` returns, the bases leave `x.txt`
/// out of every history it came from, so `desk` moves it to its trash instead of keeping a
/// file no other device has.
#[test]
fn a_returning_absent_node_drops_a_file_whose_delete_was_pruned() {
    for seed in 0..8 {
        let mut sim = Sim::new(seed, GuardSettings::default(), Faults::NONE, ops::setups());
        let (local, desk) = (sim.node("local"), sim.node("desk"));
        write_and_scan(&mut sim, local, "x.txt", 1);
        write_and_scan(&mut sim, local, "y.txt", 2);
        assert!(sim.drain(), "seed {seed}: setup never settled");
        sim.absent(desk, 120);
        for content in 3..6 {
            sim.advance(3_000);
            write_and_scan(&mut sim, local, "y.txt", content);
            sim.settle();
        }
        let now_ns = sim.now_ns();
        sim.nodes[local].fs.user_delete("x.txt", now_ns);
        sim.queue_scan(local, ScanScope::Full);
        sim.settle();
        for _ in 0..3 {
            sim.exchange_acks();
        }
        let x = path("x.txt");
        assert!(
            sim.nodes[local].planner.entry(&x).is_none(),
            "seed {seed}: the tombstone was not pruned while desk was away"
        );
        assert!(sim.nodes[desk].fs.file("x.txt").is_some(), "seed {seed}");

        assert!(
            sim.drain(),
            "seed {seed}: never settled after desk returned"
        );
        assert!(
            sim.nodes[desk].fs.file("x.txt").is_none(),
            "seed {seed}: desk kept x.txt"
        );
        assert!(sim.nodes[desk].planner.entry(&x).is_none(), "seed {seed}");
        let broken: Vec<String> = check::converged(&sim)
            .into_iter()
            .chain(check::no_content_lost(&sim))
            .chain(sim.violations.iter().cloned())
            .collect();
        assert!(broken.is_empty(), "seed {seed}: {broken:#?}");
    }
}
