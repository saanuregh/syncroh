// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sweep cases the narrower override, absence and revocation exemptions exposed.

use crate::check::no_content_lost;
use crate::ops::Op::*;
use crate::ops::{setups, small_guard};
use crate::planner_support::*;
use crate::review_clash::assert_clean;
use crate::sim::{Faults, Sim, content_hash, content_size};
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

/// Review finding: a settled tombstone no longer took in nodes that reset and pulled it again,
/// so once every holder had reset once `committed` was empty and `deleted_stays_deleted`
/// skipped it, though every node still held it. `committed` now follows the indexes.
#[test]
fn committed_follows_holders_that_reset_after_settling() {
    let mut sim = Sim::new(1, small_guard(), Faults::NONE, setups());
    let local = sim.node("local");
    let now_ns = sim.now_ns();
    for (id, name) in [(1, "a.txt"), (2, "b.txt"), (3, "c.txt"), (4, "d/x.txt")] {
        let fs = &mut sim.nodes[local].fs;
        fs.user_write(name, content_hash(id), content_size(id), now_ns)
            .unwrap();
    }
    sim.queue_scan(local, ScanScope::Full);
    sim.settle();
    sim.advance(3_000);
    let now_ns = sim.now_ns();
    sim.nodes[local].fs.user_delete("a.txt", now_ns).unwrap();
    sim.queue_scan(local, ScanScope::Paths(vec![path("a.txt")]));
    sim.settle();
    for node in (0..sim.nodes.len()).chain([0]) {
        sim.advance(3_000);
        sim.reset_index(node);
        sim.settle();
        let name = &sim.nodes[node].name;
        let tombstone = sim
            .history
            .tombstones
            .iter()
            .find(|t| t.record.path.as_str() == "a.txt")
            .unwrap();
        let holders: BTreeSet<usize> = (0..sim.nodes.len())
            .filter(|&index| {
                sim.nodes[index]
                    .planner
                    .entry(&tombstone.record.path)
                    .is_some_and(|entry| tombstone.record.version.seen_by(&entry.record.version))
            })
            .collect();
        assert!(tombstone.settled, "after the reset of {name}");
        assert_eq!(holders.len(), sim.nodes.len(), "after the reset of {name}");
        assert_eq!(tombstone.committed, holders, "after the reset of {name}");
    }
}

/// Review finding: the rename exemption in `no_content_lost` covered every record at the old
/// name with the moved bytes, also one published after the move, so losing that later version
/// went unreported. Only records published before the move are exempt now.
#[test]
fn rename_exemption_covers_only_records_before_the_move() {
    let mut sim = Sim::new(3, small_guard(), Faults::NONE, setups());
    let local = sim.node("local");
    let peer = sim.node("peer");
    sim.isolate(local);
    let now_ns = sim.now_ns();
    let fs = &mut sim.nodes[local].fs;
    fs.user_write("a.txt", content_hash(7), content_size(7), now_ns)
        .unwrap();
    sim.queue_scan(local, ScanScope::Full);
    sim.settle();
    // `local` loses its index before any peer has a.txt; its user then renames and overwrites.
    sim.reset_index(local);
    sim.settle();
    sim.advance(3_000);
    let now_ns = sim.now_ns();
    let published = sim.published.len();
    sim.nodes[local]
        .fs
        .user_rename("a.txt", "c.txt", now_ns, published)
        .unwrap();
    sim.queue_scan(local, ScanScope::Full);
    sim.settle();
    sim.heal();
    sim.settle();
    sim.advance(3_000);
    let now_ns = sim.now_ns();
    let fs = &mut sim.nodes[local].fs;
    fs.user_write("c.txt", content_hash(8), content_size(8), now_ns)
        .unwrap();
    sim.queue_scan(local, ScanScope::Full);
    sim.settle();
    // Later, `peer`'s user writes the same bytes at a.txt: a new version.
    sim.advance(3_000);
    let now_ns = sim.now_ns();
    let fs = &mut sim.nodes[peer].fs;
    fs.user_write("a.txt", content_hash(7), content_size(7), now_ns)
        .unwrap();
    sim.queue_scan(peer, ScanScope::Full);
    sim.settle();
    assert_eq!(no_content_lost(&sim), Vec::<String>::new());

    let now_ns = sim.now_ns();
    for node in &mut sim.nodes {
        node.fs.fault_trash("a.txt", now_ns);
    }
    assert!(!no_content_lost(&sim).is_empty());
}
