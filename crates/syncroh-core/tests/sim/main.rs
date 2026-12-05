// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The seeded simulator for the planner (decision 21): four devices over fake folders and a
//! faulty network, driven by proptest-generated operations, checked against the sync
//! invariants.
//!
//! - `sim`: the seeded scheduler, nodes, restarts, index resets and `drain`.
//! - `net`: broadcast, per-author pulls, relaying, block fetches and network faults.
//! - `fs`: the fake folder (case-insensitive, NFD, coarse mtimes, `expected` checks).
//! - `ops`: the proptest operations and the four-device setup.
//! - `check`: the invariants.
//! - `bugs_disk`, `bugs_merge`: ignored reproductions of the bugs the simulator found.
//!
//! Known bugs that would hide every other failure are masked, each naming its reproduction:
//! hidden directory mtimes and the name choices in `ops`, `Faults::DEFAULT`, the
//! `stale_content_fetchable`, `confirm_guard_at_once` and `restart_parked` switches on `Sim`,
//! restarts only between steps, the lenient conflict copy in `fs`, and the case-clash
//! parent in `check`. Remove a mask once its bug is fixed.

#[path = "../planner_support/mod.rs"]
mod planner_support;

mod bugs_disk;
mod bugs_merge;
mod check;
mod fs;
mod net;
mod ops;
mod sim;

use proptest::prelude::*;
use proptest::test_runner::Config;

use fs::FsMode;
use ops::{Mix, run, scenario};
use planner_support::*;
use sim::{Faults, NodeSetup};

/// A device with the key `key(seed, "device")`; seeds 2 to 7 are the `World` devices.
fn setup(name: &'static str, seed: u8, mode: FsMode) -> NodeSetup {
    NodeSetup {
        name,
        key: Arc::new(key(seed, "device")),
        mode,
    }
}

/// `PROPTEST_CASES` still applies; failures are reported with their seed and shrunk ops
/// instead of being written into the source tree.
fn config() -> Config {
    Config {
        failure_persistence: None,
        max_shrink_iters: 4096,
        ..Config::default()
    }
}

const ALL: Mix = Mix {
    restarts: true,
    resets: true,
};

/// No index resets: after one, peers that saw the author's new epoch first never get its
/// older records (`bugs_merge::old_epoch_records_refused_after_new_epoch_seen`), which
/// would hide every other convergence failure. `sim_index_reset_does_not_resurrect` covers
/// resets.
const NO_RESETS: Mix = Mix {
    restarts: true,
    resets: false,
};

proptest! {
    #![proptest_config(config())]

    #[test]
    #[ignore = "planner bug: merge order picks different winners (bugs_merge::merge_order_changes_the_winner)"]
    fn sim_converges((seed, ops) in scenario(NO_RESETS)) {
        let (sim, settled) = run(seed, &ops);
        prop_assert!(settled, "never went quiet");
        let broken = check::converged(&sim);
        prop_assert!(broken.is_empty(), "{broken:#?}");
    }

    #[test]
    fn sim_never_loses_content((seed, ops) in scenario(ALL)) {
        let (sim, _) = run(seed, &ops);
        let mut broken = check::no_content_lost(&sim);
        broken.extend(check::storage_misuse(&sim));
        prop_assert!(broken.is_empty(), "{broken:#?}");
    }

    #[test]
    fn sim_vectors_monotonic((seed, ops) in scenario(ALL)) {
        let (sim, _) = run(seed, &ops);
        prop_assert!(sim.violations.is_empty(), "{:#?}", sim.violations);
    }
}

/// A file written on `node` without the watcher noticing.
fn write_unseen(sim: &mut sim::Sim, node: usize, text: &str, content: u16) {
    let now_ns = sim.now_ns();
    let hash = sim::content_hash(content);
    let size = sim::content_size(content);
    sim.nodes[node]
        .fs
        .user_write(text, hash, size, now_ns)
        .unwrap();
}

fn write_and_scan(sim: &mut sim::Sim, node: usize, text: &str, content: u16) {
    write_unseen(sim, node, text, content);
    sim.queue_scan(node, ScanScope::Full);
}

/// Decision 62. `peer` holds `x.txt`, `y.txt` and `z.txt` and goes offline; meanwhile the
/// cluster deletes `x.txt`, and `peer`'s user edits `z.txt`. Back online, `peer` loses its
/// index.
/// After it pulls and rescans, `x.txt` stays deleted (it goes to `peer`'s trash), `y.txt` is
/// not re-sent, and the offline edit of `z.txt` survives as a conflict copy.
#[test]
fn sim_index_reset_does_not_resurrect() {
    // No unhashed scans: a file the first scan after a reset cannot hash skips the resync
    // (`bugs_merge::unhashed_file_after_reset_is_republished`), which resurrects `x.txt`.
    let faults = Faults {
        unhashed: 0,
        ..Faults::DEFAULT
    };
    for seed in 0..24 {
        let mut sim = sim::Sim::new(seed, GuardSettings::default(), faults, ops::setups());
        let (local, peer) = (sim.node("local"), sim.node("peer"));
        write_and_scan(&mut sim, local, "x.txt", 1);
        write_and_scan(&mut sim, local, "y.txt", 2);
        write_and_scan(&mut sim, local, "z.txt", 3);
        assert!(sim.drain(), "seed {seed}: setup never settled");
        sim.faults = faults;

        sim.isolate(peer);
        let now_ns = sim.now_ns();
        sim.nodes[local].fs.user_delete("x.txt", now_ns);
        sim.queue_scan(local, ScanScope::Full);
        sim.settle();
        sim.advance(3_000);
        write_unseen(&mut sim, peer, "z.txt", 9);
        let published_before = sim.published.len();
        // The reset comes once `peer` is back: reset offline, it pulls from nobody and
        // re-sends everything (`bugs_merge::reset_while_offline_republishes_everything`).
        sim.heal();
        sim.reset_index(peer);
        assert!(sim.drain(), "seed {seed}: never settled after the reset");

        let x = path("x.txt");
        for node in &sim.nodes {
            let entry = node.planner.entry(&x).expect("x.txt is known");
            assert!(
                entry.record.deleted,
                "seed {seed}: {} resurrected x.txt",
                node.name
            );
            assert!(
                node.fs.file("x.txt").is_none(),
                "seed {seed}: x.txt on {}",
                node.name
            );
        }
        let x_content = sim::content_hash(1);
        assert!(
            sim.nodes[peer].fs.trash.iter().any(|(_, old)| matches!(
                old, fs::Node::File { content, .. } if *content == x_content
            )),
            "seed {seed}: peer's x.txt did not go to its trash"
        );
        let resent: Vec<String> = sim.published[published_before..]
            .iter()
            .filter(|record| ["x.txt", "y.txt"].contains(&record.path.as_str()))
            .map(|record| check::describe(Some(record)))
            .collect();
        assert!(
            resent.is_empty(),
            "seed {seed}: re-sent after the reset: {resent:?}"
        );
        let z = sim.nodes[local].planner.entry(&path("z.txt")).unwrap();
        assert_eq!(z.record.content, Some(sim::content_hash(3)), "seed {seed}");
        let copy_kept = sim.nodes.iter().all(|node| {
            node.fs.entries().any(|(name, entry)| {
                name.as_str().starts_with("z.syncroh-conflict-")
                    && matches!(entry, fs::Node::File { content, .. } if *content == sim::content_hash(9))
            })
        });
        assert!(
            copy_kept,
            "seed {seed}: the offline edit of z.txt is not a conflict copy everywhere"
        );
        let broken = check::converged(&sim);
        assert!(broken.is_empty(), "seed {seed}: {broken:#?}");
    }
}

/// Decision 30: "two live devices with the same ID are detected and stopped". `desk` and
/// `desk2` run with the same device key, so their sequence numbers collide. Detected means a
/// device stops the folder or rejects the clone's batches for something other than a
/// sequence gap, which also happens between honest devices.
#[test]
#[ignore = "planner bug: no detection of a cloned device identity (decision 30)"]
fn sim_cloned_identity_detected() {
    let mut undetected = Vec::new();
    for seed in 0..8 {
        let nodes = vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, FsMode::default()),
            setup("desk", 7, FsMode::default()),
            setup("desk2", 7, FsMode::default()),
        ];
        let mut sim = sim::Sim::new(seed, GuardSettings::default(), Faults::DEFAULT, nodes);
        let (desk, desk2) = (sim.node("desk"), sim.node("desk2"));
        let cloned = sim.nodes[desk].planner_me();
        write_and_scan(&mut sim, desk, "a.txt", 1);
        write_and_scan(&mut sim, desk2, "b.txt", 2);
        sim.run_steps(30);
        write_and_scan(&mut sim, desk, "c.txt", 3);
        write_and_scan(&mut sim, desk2, "d/x.txt", 4);
        sim.drain();

        let detected = sim.nodes.iter().any(|node| {
            node.paused
                || node.reports.iter().any(|report| match report {
                    StatusEvent::BatchRejected { author, reason } => {
                        *author == cloned && !matches!(reason, RejectReason::SequenceGap { .. })
                    }
                    _ => false,
                })
        });
        if !detected {
            let local = &sim.nodes[sim.node("local")];
            let lost: Vec<&str> = ["a.txt", "b.txt", "c.txt", "d/x.txt"]
                .into_iter()
                .filter(|name| local.planner.entry(&path(name)).is_none())
                .collect();
            undetected.push(format!(
                "seed {seed}: undetected; never reached local: {lost:?}"
            ));
        }
    }
    assert!(undetected.is_empty(), "{undetected:#?}");
}

/// Decisions 47 and 51. The receive-only `nas` forges: an edit and a delete signed as
/// itself, a relayed batch of `local`'s with a record changed, and a batch claiming to be
/// `peer`'s. Its own planner never sends its user's edit. Every other device rejects each
/// forgery, directly or relayed through `desk`, and none of the forged content lands.
#[test]
fn sim_receive_only_forgery_rejected() {
    use syncroh_core::index::SignedBatch;
    for seed in 0..8 {
        let mut sim = sim::Sim::new(
            seed,
            GuardSettings::default(),
            Faults::DEFAULT,
            ops::setups(),
        );
        let (local, desk, nas) = (sim.node("local"), sim.node("desk"), sim.node("nas"));
        write_and_scan(&mut sim, local, "a.txt", 1);
        assert!(sim.drain(), "seed {seed}: setup never settled");
        sim.faults = Faults::DEFAULT;
        // The nas user's own edit stays local.
        write_and_scan(&mut sim, nas, "a.txt", 50);

        let world = &sim.world;
        let nas_key = sim.nodes[nas].key.clone();
        let synced = sim.nodes[local]
            .planner
            .entry(&path("a.txt"))
            .unwrap()
            .record
            .clone();
        let device = DeviceShort::of(&nas_key.public().fingerprint());
        let forged_record = |content: Option<u16>, sequence| {
            let mut version = synced.version.clone();
            version.bump(device, T0 + 1_000).unwrap();
            FileRecord {
                deleted: content.is_none(),
                content: content.map(sim::content_hash),
                size: content.map_or(0, sim::content_size),
                content_version: version.clone(),
                version,
                modified_by: device,
                sequence,
                ..synced.clone()
            }
        };
        let sign = |records: Vec<FileRecord>| {
            let first = records[0].sequence;
            SignedBatch::sign(&nas_key, &world.root, FOLDER.to_owned(), 1, first, records).unwrap()
        };
        let edit = sign(vec![forged_record(Some(66), 1)]);
        let delete = sign(vec![forged_record(None, 2)]);
        let mut tampered = sim.nodes[nas]
            .store
            .iter()
            .find(|batch| batch.author == sim.nodes[local].planner_me())
            .expect("nas holds local's batch")
            .clone();
        tampered.records[0].content = Some(sim::content_hash(67));
        let mut impersonation = sign(vec![forged_record(Some(68), 3)]);
        impersonation.author = world.peer.public().fingerprint();

        sim.inject(nas, edit.clone());
        sim.inject(nas, delete);
        sim.inject(nas, tampered.clone());
        sim.inject(nas, impersonation);
        // `desk` relays what it was handed, as any device may (decision 51).
        sim.nodes[desk].store.push(edit);
        sim.nodes[desk].store.push(tampered);
        sim.drain();

        let forged: Vec<[u8; 32]> = [66, 67, 68].map(sim::content_hash).to_vec();
        for (index, node) in sim.nodes.iter().enumerate() {
            if index == nas {
                continue;
            }
            let rejected = |wanted: &dyn Fn(&RejectReason) -> bool| {
                node.reports.iter().any(|report| {
                    matches!(report, StatusEvent::BatchRejected { reason, .. } if wanted(reason))
                })
            };
            assert!(
                rejected(&|reason| matches!(
                    reason,
                    RejectReason::Unauthorized { deleted: false, .. }
                )),
                "seed {seed}: {} took nas's edit",
                node.name
            );
            assert!(
                rejected(&|reason| matches!(reason, RejectReason::BadSignature(_))),
                "seed {seed}: {} took a tampered or impersonating batch",
                node.name
            );
            let entry = node.planner.entry(&path("a.txt")).unwrap();
            assert_eq!(
                entry.record.content,
                Some(sim::content_hash(1)),
                "seed {seed}: {}",
                node.name
            );
            assert_ne!(
                entry.record.modified_by, device,
                "seed {seed}: {}",
                node.name
            );
            let landed = node.fs.entries().any(|(_, entry)| {
                matches!(entry, fs::Node::File { content, .. } if forged.contains(content))
            });
            assert!(!landed, "seed {seed}: forged content on {}", node.name);
        }
        let sent_by_nas = sim
            .published
            .iter()
            .any(|record| record.modified_by == device);
        assert!(!sent_by_nas, "seed {seed}: nas sent its own edit");
        assert!(
            sim.nodes[nas]
                .reports
                .contains(&StatusEvent::LocalChangeNotAllowed {
                    path: path("a.txt")
                })
        );
    }
}
