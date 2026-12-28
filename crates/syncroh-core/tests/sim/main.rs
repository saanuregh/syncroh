// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The seeded simulator for the planner (decision 21): four devices over fake folders and a
//! faulty network, driven by proptest-generated operations, checked against the sync
//! invariants.
//!
//! - `sim`: the seeded scheduler, nodes, restarts, index resets and `drain`.
//! - `net`: broadcast, per-author pulls, relaying, block fetches and network faults.
//! - `fs`: the fake folder (case-insensitive, NFD, coarse mtimes, no exec bits or symlinks,
//!   `expected` checks).
//! - `ops`: the proptest operations and the four-device setup.
//! - `check`: the invariants.
//! - `exec_bits`: devices without exec bits never change one.
//! - `bugs_disk`, `bugs_merge`: regression scenarios for the bugs the simulator found.
//!
//! The proptests start from a fixed seed, so a run is reproducible; set `PROPTEST_RNG_SEED`
//! to explore others.

#[path = "../planner_support/mod.rs"]
mod planner_support;

mod bugs_disk;
mod bugs_merge;
mod check;
mod compaction;
mod compaction_sweep;
mod exec_bits;
mod fs;
mod guard_gather;
mod guard_lift;
mod history;
mod lifecycle;
mod limits;
mod narrow_checks;
mod net;
mod ops;
mod review;
mod review_clash;
mod review_limits;
mod review_sweep;
mod sched;
mod sim;
mod spec;
mod split_delete;
mod watch;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};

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

/// The seed the proptests start from when `PROPTEST_RNG_SEED` is unset.
const RNG_SEED: u64 = 20_261_205;

/// `PROPTEST_CASES` and `PROPTEST_RNG_SEED` still apply; failures are reported with their seed
/// and shrunk ops instead of being written into the source tree.
fn config() -> Config {
    let defaults = Config::default();
    let rng_seed = match defaults.rng_seed {
        RngSeed::Random => RngSeed::Fixed(RNG_SEED),
        fixed => fixed,
    };
    Config {
        failure_persistence: None,
        max_shrink_iters: 4096,
        rng_seed,
        ..defaults
    }
}

const ALL: Mix = Mix {
    restarts: true,
    resets: true,
    spec_changes: true,
};

proptest! {
    #![proptest_config(config())]

    #[test]
    fn sim_converges((seed, ops) in scenario(ALL)) {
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
    fn sim_deleted_stays_deleted((seed, ops) in scenario(ALL)) {
        let (sim, settled) = run(seed, &ops);
        prop_assert!(settled, "never went quiet");
        let broken = check::deleted_stays_deleted(&sim);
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
/// cluster deletes `x.txt`, and `peer`'s user edits `z.txt`. Still offline, `peer` loses its
/// index, then reconnects.
/// After it pulls and rescans, `x.txt` stays deleted (it goes to `peer`'s trash), `y.txt` is
/// not re-sent, and the offline edit of `z.txt` survives as a conflict copy.
#[test]
fn sim_index_reset_does_not_resurrect() {
    let faults = Faults::DEFAULT;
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
        sim.reset_index(peer);
        sim.settle();
        sim.heal();
        assert!(sim.drain(), "seed {seed}: never settled after the reset");

        // The drain's acknowledgements may prune the tombstone (M2 decision 5).
        let x = path("x.txt");
        for node in &sim.nodes {
            assert!(
                node.planner
                    .entry(&x)
                    .is_none_or(|entry| entry.record.deleted),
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

/// A directory one device cannot list keeps its files on every device: the scan reports it as
/// unknown, so its entries are neither deleted there nor anywhere else. Once readable again,
/// the folder converges as before.
#[test]
fn sim_unreadable_subtree_does_not_propagate_deletes() {
    let faults = Faults::DEFAULT;
    for seed in 0..16 {
        let mut sim = sim::Sim::new(seed, GuardSettings::default(), faults, ops::setups());
        let local = sim.node("local");
        write_and_scan(&mut sim, local, "photos/a.jpg", 1);
        write_and_scan(&mut sim, local, "photos/b.jpg", 2);
        write_and_scan(&mut sim, local, "top.txt", 3);
        assert!(sim.drain(), "seed {seed}: setup never settled");

        sim.nodes[local].fs.set_unreadable("photos", true);
        sim.queue_scan(local, ScanScope::Full);
        assert!(sim.drain(), "seed {seed}: never settled while unreadable");
        for node in &sim.nodes {
            for name in ["photos/a.jpg", "photos/b.jpg"] {
                let entry = node.planner.entry(&path(name)).expect("still known");
                assert!(
                    !entry.record.deleted,
                    "seed {seed}: {} deleted {name}",
                    node.name
                );
                assert!(
                    node.fs.file(name).is_some(),
                    "seed {seed}: {name} gone on {}",
                    node.name
                );
            }
        }

        sim.nodes[local].fs.set_unreadable("photos", false);
        sim.queue_scan(local, ScanScope::Full);
        assert!(
            sim.drain(),
            "seed {seed}: never settled after it became readable"
        );
        let broken = check::converged(&sim);
        assert!(broken.is_empty(), "seed {seed}: {broken:#?}");
    }
}

/// Decision 30: "two live devices with the same ID are detected and stopped". `desk` and
/// `desk2` run with the same device key, so their sequence numbers collide. Detected means a
/// device stops the folder or rejects the clone's batches for something other than a
/// sequence gap, which also happens between honest devices. The honest devices also see two
/// versions of one sequence, refuse that identity, and keep their own folders running.
#[test]
fn sim_cloned_identity_detected() {
    let mut undetected = Vec::new();
    let mut collisions = 0;
    for seed in 0..8 {
        let nodes = vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, FsMode::default()),
            setup("desk", 7, FsMode::default()),
            setup("desk2", 7, FsMode::default()),
        ];
        // No dropped messages: an honest device can only notice a clone whose colliding
        // batches both reach it, and peers never re-serve a sequence they think it has.
        let mut sim = sim::Sim::new(seed, GuardSettings::default(), Faults::NONE, nodes);
        let (desk, desk2) = (sim.node("desk"), sim.node("desk2"));
        let cloned = sim.nodes[desk].planner_me();
        write_and_scan(&mut sim, desk, "a.txt", 1);
        write_and_scan(&mut sim, desk2, "b.txt", 2);
        sim.run_steps(30);
        write_and_scan(&mut sim, desk, "c.txt", 3);
        write_and_scan(&mut sim, desk2, "d/x.txt", 4);
        sim.drain();

        let detected = sim.nodes.iter().any(|node| {
            node.paused == Some(PauseReason::ClonedIdentity)
                || node.reports.iter().any(|report| match report {
                    StatusEvent::BatchRejected { author, reason } => {
                        *author == cloned && !matches!(reason, RejectReason::SequenceGap { .. })
                    }
                    _ => false,
                })
        });
        // When both clones published one sequence, the honest devices notice too, and refuse
        // the cloned author without stopping. (A clone that stops before publishing collides
        // with nothing.)
        let short = DeviceShort::of(&cloned);
        let by_clone: Vec<&FileRecord> = sim
            .published
            .iter()
            .filter(|record| record.modified_by == short)
            .collect();
        let collided = by_clone
            .iter()
            .any(|a| by_clone.iter().any(|b| a.sequence == b.sequence && a != b));
        collisions += usize::from(collided);
        for honest in ["local", "peer"] {
            let node = &sim.nodes[sim.node(honest)];
            let noticed = node.reports.iter().any(|report| {
                matches!(report, StatusEvent::BatchRejected {
                    author,
                    reason: RejectReason::ClonedIdentity { .. },
                } if *author == cloned)
            });
            if collided && !noticed {
                undetected.push(format!("seed {seed}: {honest} never noticed the clone"));
            }
            if node.paused.is_some() {
                undetected.push(format!("seed {seed}: {honest} stopped: {:?}", node.paused));
            }
        }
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
    assert!(collisions > 0, "no seed made the clones collide");
}

/// Decisions 47 and 51. The receive-only `nas` forges: an edit and a delete signed as
/// itself, a relayed batch of `local`'s with a record changed, and a batch claiming to be
/// `peer`'s. Its own planner never sends its user's edit. Every other device rejects each
/// forgery, directly or relayed through `desk`, and none of the forged content lands. The
/// nas planner, handed back batches with its identity that it never signed, stops the folder
/// (decision 30).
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
        sim.settle();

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
        assert_eq!(
            sim.nodes[nas].paused,
            Some(PauseReason::ClonedIdentity),
            "seed {seed}"
        );
    }
}

/// The save contract on `Command::SendBatch`. `local` sends `a.txt`, then crashes and comes
/// back from a state saved before that send, which breaks the contract: it signs another
/// record under the same sequence, and the cluster stops trusting that identity. Restarting
/// from the state saved before the last send, as the contract allows, signs nothing twice.
#[test]
fn sim_restart_against_the_save_contract_is_caught() {
    let nodes = || {
        vec![
            setup("local", 2, FsMode::default()),
            setup("peer", 3, FsMode::default()),
        ]
    };
    let (local, peer) = (0, 1);

    let mut sim = sim::Sim::strict(1, nodes());
    assert!(sim.drain());
    let before_send = sim.nodes[local].planner.state();
    write_and_scan(&mut sim, local, "a.txt", 1);
    assert!(sim.drain());
    sim.restart_from(local, before_send);
    write_and_scan(&mut sim, local, "b.txt", 2);
    sim.drain();
    let me = sim.nodes[local].planner_me();
    let peer_noticed = sim.nodes[peer].reports.iter().any(|report| {
        matches!(report, StatusEvent::BatchRejected {
            author,
            reason: RejectReason::ClonedIdentity { .. },
        } if *author == me)
    });
    assert!(
        peer_noticed || sim.nodes[local].paused == Some(PauseReason::ClonedIdentity),
        "a reused sequence went unnoticed"
    );

    let mut sim = sim::Sim::strict(1, nodes());
    assert!(sim.drain());
    write_and_scan(&mut sim, local, "a.txt", 1);
    assert!(sim.drain());
    sim.restart_from_last_send(local);
    write_and_scan(&mut sim, local, "b.txt", 2);
    assert!(sim.drain());
    let broken = check::converged(&sim);
    assert!(broken.is_empty(), "{broken:#?}");
}
