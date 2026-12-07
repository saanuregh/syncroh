// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log snapshots, pruning and late entries (plan M2 decisions 13, 14).

mod common;

use common::*;
use syncroh_core::log::{MAX_SIDE_ENTRIES, SnapshotState};

/// The head's snapshot, signed by `root`.
fn snapshot(log: &Log, root: &SigningKey) -> Entry {
    let mut entry = log.snapshot().unwrap();
    entry.sign(root).unwrap();
    entry
}

/// Takes a snapshot of `c.log`, which then starts from it.
fn prune(c: &mut Cluster) -> Entry {
    let entry = snapshot(&c.log, &c.root);
    assert_eq!(c.log.accept(entry.clone()).unwrap(), Accepted::Extended);
    entry
}

fn state(entry: &Entry) -> &SnapshotState {
    match &entry.body {
        EntryBody::Snapshot { state, .. } => state,
        other => panic!("not a snapshot: {other:?}"),
    }
}

fn rotation(parent: LogHash, old: &SigningKey, new: &SigningKey) -> Entry {
    let body = EntryBody::RootRotate {
        new_root: new.public(),
    };
    let mut entry = signed(parent, body, old);
    entry.sign(new).unwrap();
    entry
}

/// A spec on `parent` with every enrolled device, these admins and `photos` members, at the
/// head's `min_version`.
fn next_spec(c: &Cluster, parent: LogHash, admins: &[&Device], members: &[&Device]) -> ClusterSpec {
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let mut next = spec(parent, &all, admins, members);
    next.min_version = c.log.head_spec().min_version;
    next
}

#[test]
fn snapshot_prunes_and_verifies_from_the_genesis_pin() {
    let mut c = cluster();
    let before = c.log.current_spec();
    let pruned_head = c.log.head();
    let entry = prune(&mut c);
    assert_eq!(entry.version, 2);
    assert_eq!(entry.parent, pruned_head);
    assert_eq!(c.log.start_hash(), entry.hash().unwrap());
    assert_eq!(all_entries(&c.log), vec![entry.clone()]);
    assert_eq!(c.log.current_spec(), before);
    assert_eq!(c.log.cluster_id(), fp(&c.root));

    let decoded = Entry::from_bytes(&entry.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, entry);
    let restarted = Log::verify_from_root(&fp(&c.root), std::slice::from_ref(&entry)).unwrap();
    assert_eq!(restarted.current_spec(), before);
    assert_eq!(restarted.head(), entry.hash().unwrap());
    assert!(matches!(
        Log::verify_from_root(&fp(&key(40, "root")), &[entry]),
        Err(LogError::WrongRoot { .. })
    ));

    // The log goes on from the snapshot, and a copy of a pruned entry is ignored.
    let next = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1]);
    let after = c.log.apply(next, &c.h.key).unwrap();
    let mut full = cluster();
    let genesis = all_entries(&full.log).remove(0);
    assert_eq!(c.log.accept(genesis).unwrap(), Accepted::AlreadyKnown);

    // A device holding the snapshot's head prunes once the snapshot arrives.
    let snapshot_entry = c.log.entries().next().unwrap().clone();
    assert_eq!(
        full.log.accept(snapshot_entry.clone()).unwrap(),
        Accepted::Extended
    );
    assert_eq!(full.log.start_hash(), snapshot_entry.hash().unwrap());
    assert_eq!(full.log.accept(after).unwrap(), Accepted::Extended);
    assert_eq!(full.log.head(), c.log.head());
}

#[test]
fn snapshot_verifies_from_a_rotated_pin() {
    let mut c = cluster();
    let r1 = key(20, "root");
    let r2 = key(21, "root");
    let first = rotation(c.log.head(), &c.root, &r1);
    c.log.accept(first).unwrap();
    let second = rotation(c.log.head(), &r1, &r2);
    c.log.accept(second).unwrap();
    assert!(matches!(
        c.log.accept(snapshot(&c.log, &r1)),
        Err(LogError::UnauthorizedSigner { .. })
    ));
    let entry = snapshot(&c.log, &r2);
    assert_eq!(state(&entry).rotations.len(), 2);
    assert_eq!(c.log.accept(entry.clone()).unwrap(), Accepted::Extended);
    for pin in [&c.root, &r1, &r2] {
        let log = Log::verify_from_root(&fp(pin), std::slice::from_ref(&entry)).unwrap();
        assert_eq!(log.head_root(), fp(&r2));
        assert_eq!(log.cluster_id(), fp(&c.root));
    }
    assert!(matches!(
        Log::verify_from_root(&fp(&key(22, "root")), std::slice::from_ref(&entry)),
        Err(LogError::WrongRoot { .. })
    ));
    // Only the current root signs on; a pruned root cannot be rotated to again.
    assert!(matches!(
        c.log.append(cert(&c.d1), &r1),
        Err(LogError::UnauthorizedSigner { .. })
    ));
    c.log.append(cert(&c.d1), &r2).unwrap();
    assert!(matches!(
        c.log.accept(rotation(c.log.head(), &r2, &r1)),
        Err(LogError::RootReused(_))
    ));
}

#[test]
fn a_demoted_admin_is_not_certified_again() {
    let mut c = cluster();
    let demote = next_spec(&c, c.log.head(), &[&c.h], &[&c.d1, &c.d2, &c.d3]);
    c.log.apply(demote, &c.h.key).unwrap();
    let entry = prune(&mut c);
    assert_eq!(state(&entry).admin_certs.len(), 1);
    let carried = Entry::from_bytes(&state(&entry).admin_certs[0]).unwrap();
    assert_eq!(carried.body, cert(&c.h));

    let log = Log::verify_from_root(&fp(&c.root), &[entry]).unwrap();
    assert_eq!(log.current_spec().admins, set(&[&c.h]));
    let promote = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1]);
    assert!(matches!(
        c.log.apply(promote, &c.h.key),
        Err(LogError::AdminNotCertified(name)) if name == "m"
    ));
}

#[test]
fn only_the_root_signs_a_snapshot() {
    let mut c = cluster();
    let revoke = EntryBody::AdminRevoke { device: c.m.fp() };
    c.log.append(revoke, &c.h.key).unwrap();
    let unsigned = c.log.snapshot().unwrap();
    for signer in [&c.m.key, &c.h.key] {
        let mut forged = unsigned.clone();
        forged.sign(signer).unwrap();
        assert!(matches!(
            c.log.accept(forged.clone()),
            Err(LogError::UnauthorizedSigner { .. })
        ));
        assert!(matches!(
            Log::verify_from_root(&fp(&c.root), &[forged]),
            Err(LogError::UnauthorizedSigner { .. })
        ));
    }
    // A snapshot whose state differs from its head's is refused, even root-signed.
    let mut tampered = unsigned.clone();
    if let EntryBody::Snapshot { state, .. } = &mut tampered.body {
        let mut spec = state.spec.clone();
        spec.approvals = 2;
        state.spec = spec;
    }
    tampered.sign(&c.root).unwrap();
    assert!(matches!(
        c.log.accept(tampered),
        Err(LogError::BadSnapshot(_))
    ));
}

#[test]
fn no_snapshot_while_forked() {
    let mut c = cluster();
    fork(&mut c);
    assert!(matches!(
        c.log.snapshot(),
        Err(LogError::SnapshotDuringFork)
    ));
    let fresh = cluster();
    let genesis_only = Log::verify_from_root(&fp(&fresh.root), &all_entries(&fresh.log)[..1]);
    assert!(matches!(
        genesis_only.unwrap().snapshot(),
        Err(LogError::NothingToPrune)
    ));
}

#[test]
fn late_entries_take_effect_only_when_root_signed_or_revocations() {
    let mut c = cluster();
    let pruned_head = c.log.head();
    let older = all_entries(&c.log)[1].hash().unwrap();
    prune(&mut c);

    // A revocation by an admin at the snapshot, built on the pruned head: a fork branch.
    let revoke = signed(
        pruned_head,
        EntryBody::AdminRevoke { device: c.m.fp() },
        &c.h.key,
    );
    assert_eq!(c.log.accept(revoke.clone()).unwrap(), Accepted::Forked);
    assert_eq!(c.log.current_spec().admins, set(&[&c.h]));
    assert!(c.log.fork().is_some());
    assert!(!c.log.history_conflict());

    // A root-signed entry on an older pruned entry is taken too.
    let rooted = signed(older, cert(&c.d1), &c.root);
    assert_eq!(c.log.accept(rooted).unwrap(), Accepted::Forked);

    // An entry whose signer was no admin at the snapshot cannot be checked: ignored.
    let unknown = signed(
        pruned_head,
        EntryBody::AdminRevoke { device: c.h.fp() },
        &c.d1.key,
    );
    assert_eq!(c.log.accept(unknown).unwrap(), Accepted::Unplaced);

    // Restarting from the stored entries keeps the late ones.
    let restarted = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    assert_eq!(restarted.heads().len(), c.log.heads().len());
    assert_eq!(restarted.current_spec(), c.log.current_spec());
}

#[test]
fn other_late_entries_freeze_cluster_changes_until_a_merge() {
    let mut c = cluster();
    let pruned_head = c.log.head();
    prune(&mut c);
    let grant = next_spec(&c, pruned_head, &[&c.h, &c.m], &[&c.d1, &c.d2, &c.d3, &c.h]);
    let late = signed(pruned_head, EntryBody::SpecUpdate { spec: grant }, &c.h.key);
    assert_eq!(c.log.accept(late.clone()).unwrap(), Accepted::Refused);
    assert!(c.log.history_conflict());
    assert!(c.log.fork().is_none());
    let next = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1]);
    assert!(matches!(
        c.log.apply(next.clone(), &c.h.key),
        Err(LogError::PrunedHistoryConflict)
    ));
    assert!(matches!(
        c.log.snapshot(),
        Err(LogError::PrunedHistoryConflict)
    ));

    // A merge naming the refused entry, which this device does not hold, lifts the freeze.
    assert_eq!(c.log.merge_target(), Some(late.hash().unwrap()));
    let merged = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1, &c.d2]);
    let mut merge = c.log.next_entry(c.log.spec_change(merged)).unwrap();
    merge.sign(&c.h.key).unwrap();
    assert_eq!(c.log.accept(merge).unwrap(), Accepted::Extended);
    assert!(!c.log.history_conflict());
    let mut next = next;
    next.base = Some(c.log.head());
    c.log.apply(next, &c.h.key).unwrap();
}

#[test]
fn caps_do_not_block_revocations() {
    let mut c = cluster();
    let base = c.log.head();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    c.log
        .apply(spec(base, &all, &[&c.h, &c.m], &[&c.d1]), &c.h.key)
        .unwrap();
    let mut parent = base;
    for _ in 0..MAX_SIDE_ENTRIES {
        let entry = signed(parent, cert(&c.d1), &c.root);
        c.log.accept(entry.clone()).unwrap();
        parent = entry.hash().unwrap();
    }
    assert!(matches!(
        c.log.accept(signed(parent, cert(&c.d2), &c.root)),
        Err(LogError::TooManySideEntries)
    ));
    let revoke = signed(
        parent,
        EntryBody::AdminRevoke { device: c.d1.fp() },
        &c.h.key,
    );
    assert!(c.log.accept(revoke).is_ok());
}

#[test]
fn a_device_behind_a_snapshot_restarts_from_it() {
    let mut c = cluster();
    let behind_entries = all_entries(&c.log);
    let next = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1]);
    c.log.apply(next, &c.h.key).unwrap();
    let unpruned = all_entries(&c.log);
    let entry = prune(&mut c);

    let mut behind = Log::verify_from_root(&fp(&c.root), &behind_entries).unwrap();
    assert_eq!(behind.accept(entry.clone()).unwrap(), Accepted::Extended);
    assert_eq!(behind.start_hash(), entry.hash().unwrap());
    assert_eq!(behind.current_spec(), c.log.current_spec());
    for old in &unpruned {
        assert_eq!(behind.accept(old.clone()).unwrap(), Accepted::AlreadyKnown);
    }

    // What a pruned peer sends: the snapshot and later entries, never what it pruned.
    let have: BTreeSet<LogHash> = behind_entries.iter().map(|e| e.hash().unwrap()).collect();
    assert_eq!(c.log.missing_from(&have), vec![&entry]);
    // A peer that holds the snapshot's head sends nothing older.
    let full_entries: Vec<Entry> = unpruned.into_iter().chain([entry.clone()]).collect();
    let full = Log::verify_from_root(&fp(&c.root), &full_entries).unwrap();
    assert_eq!(full.start_hash(), full_entries[0].hash().unwrap());
    assert!(full.missing_from(&c.log.held_hashes()).is_empty());
}

#[test]
fn a_snapshot_by_a_rotated_away_root_is_refused_after_the_rotation() {
    let mut c = cluster();
    // A holder of the leaked genesis root signs an entry and a snapshot of it.
    let mut thief = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    thief.append(cert(&c.d1), &c.root).unwrap();
    let leaked = snapshot(&thief, &c.root);

    let r1 = key(20, "root");
    c.log.accept(rotation(c.log.head(), &c.root, &r1)).unwrap();
    assert!(matches!(
        c.log.accept(leaked.clone()),
        Err(LogError::SnapshotBehind(root)) if root == fp(&r1)
    ));
    let mut repinned = Log::verify_from_root(&fp(&r1), &all_entries(&c.log)).unwrap();
    assert!(matches!(
        repinned.accept(leaked),
        Err(LogError::SnapshotBehind(_))
    ));
}

#[test]
fn a_snapshot_needs_entry_version_2() {
    let mut c = cluster();
    let mut entry = c.log.snapshot().unwrap();
    assert_eq!(entry.version, 2);
    entry.version = 1;
    entry.sign(&c.root).unwrap();
    assert!(matches!(
        c.log.accept(entry),
        Err(LogError::NeedsVersion { needed: 2, .. })
    ));
}

#[test]
fn a_spec_change_during_a_fork_merges_the_other_head() {
    let mut c = cluster();
    let next = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1]);
    assert!(matches!(
        c.log.spec_change(next),
        EntryBody::SpecUpdate { .. }
    ));
    let (_, a, b) = fork(&mut c);
    let other = if c.log.head() == a.hash().unwrap() {
        b
    } else {
        a
    };
    assert_eq!(c.log.merge_target(), Some(other.hash().unwrap()));
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let merged = spec(c.log.head(), &all, &[&c.h, &c.m], &[&c.d1]);
    let body = c.log.spec_change(merged);
    assert!(matches!(&body, EntryBody::Merge { other_parent, .. }
        if *other_parent == other.hash().unwrap()));
    c.log.append(body, &c.h.key).unwrap();
    assert!(c.log.fork().is_none());
    assert_eq!(c.log.merge_target(), None);
}

/// A device that starts from a newer snapshot never goes back to an older one, also once the
/// archive that named the older one is gone (a device that enrolled from the newer snapshot,
/// or ran `store vacuum`).
#[test]
fn an_older_snapshot_is_never_adopted() {
    let mut c = cluster();
    let first = prune(&mut c);
    let revoke = EntryBody::AdminRevoke { device: c.m.fp() };
    c.log.append(revoke, &c.h.key).unwrap();
    let second = prune(&mut c);
    assert_eq!(c.log.current_spec().admins, set(&[&c.h]));
    assert_eq!(c.log.accept(first.clone()).unwrap(), Accepted::AlreadyKnown);

    let mut fresh = Log::verify_from_root(&fp(&c.root), std::slice::from_ref(&second)).unwrap();
    assert_eq!(fresh.accept(first.clone()).unwrap(), Accepted::Unplaced);
    assert_eq!(fresh.start_hash(), second.hash().unwrap());
    assert_eq!(fresh.current_spec().admins, set(&[&c.h]));

    // A device behind both takes the newer one after the older one, never the reverse.
    let mut behind = Log::verify_from_root(&fp(&c.root), std::slice::from_ref(&first)).unwrap();
    assert_eq!(behind.accept(second.clone()).unwrap(), Accepted::Extended);
    assert_eq!(behind.accept(first).unwrap(), Accepted::AlreadyKnown);
    assert_eq!(behind.current_spec().admins, set(&[&c.h]));
}

/// A holder of the leaked genesis root rotates to a root of its own and snapshots; the owner
/// rotates and snapshots too. A device pinned to the genesis root that holds neither rotation
/// freezes cluster changes once it has seen both snapshots, in either order. A device pinned
/// to the owner's new root ignores the thief's snapshot.
#[test]
fn snapshots_carrying_competing_rotations_freeze_in_either_order() {
    let c = cluster();
    let base = all_entries(&c.log);
    let rotated_snapshot = |new: &SigningKey| {
        let mut log = Log::verify_from_root(&fp(&c.root), &base).unwrap();
        log.accept(rotation(log.head(), &c.root, new)).unwrap();
        log.append(cert(&c.d1), new).unwrap();
        snapshot(&log, new)
    };
    let (r1, thief_root) = (key(20, "root"), key(30, "root"));
    let owner = rotated_snapshot(&r1);
    let thief = rotated_snapshot(&thief_root);
    for (first, second) in [(&thief, &owner), (&owner, &thief)] {
        let mut device = Log::verify_from_root(&fp(&c.root), &base).unwrap();
        assert_eq!(device.accept(first.clone()).unwrap(), Accepted::Extended);
        assert_eq!(device.accept(second.clone()).unwrap(), Accepted::Refused);
        assert!(device.history_conflict());
        let next = device.head_spec();
        assert!(matches!(
            device.apply(next, &c.h.key),
            Err(LogError::PrunedHistoryConflict)
        ));
    }

    let mut repinned = Log::verify_from_root(&fp(&r1), std::slice::from_ref(&owner)).unwrap();
    assert_eq!(repinned.accept(thief).unwrap(), Accepted::Unplaced);
    assert!(!repinned.history_conflict());
    assert_eq!(repinned.head_root(), fp(&r1));
}

/// A device that holds the head a carried rotation builds on takes the rotation as an entry,
/// so a rival rotation it holds competes with it as designed.
#[test]
fn a_carried_rotation_competes_with_a_held_one() {
    let mut c = cluster();
    let base = c.log.head();
    let (r1, thief_root) = (key(20, "root"), key(30, "root"));
    let mut thief = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    thief.accept(rotation(base, &c.root, &thief_root)).unwrap();
    thief.append(cert(&c.d1), &thief_root).unwrap();
    let leaked = snapshot(&thief, &thief_root);

    c.log.accept(rotation(base, &c.root, &r1)).unwrap();
    assert_eq!(c.log.accept(leaked).unwrap(), Accepted::Unplaced);
    assert!(c.log.competing_rotations());
    assert!(c.log.fork().is_some());
}

/// Two admins revoke each other concurrently: both revocations count and neither is live, so
/// the head stays at their parent. A root snapshot of that head, made where neither had
/// arrived, must not bring either admin back, whatever the arrival order.
#[test]
fn mutual_revocations_survive_a_snapshot_of_their_parent() {
    let c = cluster();
    let base = all_entries(&c.log);
    let parent = c.log.head();
    let by_h = signed(
        parent,
        EntryBody::AdminRevoke { device: c.m.fp() },
        &c.h.key,
    );
    let by_m = signed(
        parent,
        EntryBody::AdminRevoke { device: c.h.fp() },
        &c.m.key,
    );
    let taken = snapshot(&c.log, &c.root);
    let orders = [
        [&by_h, &by_m, &taken],
        [&taken, &by_h, &by_m],
        [&by_h, &taken, &by_m],
        [&by_m, &by_h, &taken],
    ];
    for (number, order) in orders.into_iter().enumerate() {
        let mut device = Log::verify_from_root(&fp(&c.root), &base).unwrap();
        for entry in order {
            device.accept(entry.clone()).unwrap();
        }
        assert_eq!(device.current_spec().admins, set(&[]), "order {number}");
        let restarted = Log::verify_from_root(&fp(&c.root), &all_entries(&device)).unwrap();
        assert_eq!(restarted.current_spec().admins, set(&[]), "order {number}");
    }

    let mut holder = Log::verify_from_root(&fp(&c.root), &base).unwrap();
    holder.accept(by_h).unwrap();
    holder.accept(by_m).unwrap();
    assert!(matches!(
        holder.snapshot(),
        Err(LogError::RevokedAdminInSnapshot(_))
    ));
}

/// Only a merge that names a refused late entry lifts the freeze it caused.
#[test]
fn a_merge_naming_another_entry_keeps_the_freeze() {
    let mut c = cluster();
    let pruned_head = c.log.head();
    prune(&mut c);
    let grant = next_spec(&c, pruned_head, &[&c.h, &c.m], &[&c.d1, &c.d2, &c.d3, &c.h]);
    let late = signed(pruned_head, EntryBody::SpecUpdate { spec: grant }, &c.h.key);
    assert_eq!(c.log.accept(late.clone()).unwrap(), Accepted::Refused);

    let unrelated = LogHash::from_bytes([7; 48]);
    let merged = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1, &c.d2]);
    let body = EntryBody::Merge {
        other_parent: unrelated,
        spec: merged,
    };
    c.log.append(body, &c.h.key).unwrap();
    assert!(c.log.history_conflict());
    assert_eq!(c.log.merge_target(), Some(late.hash().unwrap()));
}

/// A log from genesis that holds the owner's rotation refuses a snapshot carrying a rival
/// rotation it cannot place, and a merge naming that snapshot lifts the freeze.
#[test]
fn a_merge_names_a_refused_snapshot_in_a_log_from_genesis() {
    let mut c = cluster();
    let mut thief = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    thief.append(cert(&c.d1), &c.root).unwrap();
    let thief_root = key(30, "root");
    thief
        .accept(rotation(thief.head(), &c.root, &thief_root))
        .unwrap();
    let leaked = snapshot(&thief, &thief_root);

    c.log
        .accept(rotation(c.log.head(), &c.root, &key(20, "root")))
        .unwrap();
    assert_eq!(c.log.accept(leaked.clone()).unwrap(), Accepted::Refused);
    assert_eq!(c.log.merge_target(), Some(leaked.hash().unwrap()));
    let merged = next_spec(&c, c.log.head(), &[&c.h, &c.m], &[&c.d1]);
    let merge = c.log.spec_change(merged);
    assert_eq!(
        c.log.accept(signed(c.log.head(), merge, &c.h.key)).unwrap(),
        Accepted::Extended
    );
    assert!(!c.log.history_conflict());
}
