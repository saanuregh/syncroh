// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Root rotation (plan M2 decisions 7-9) and entry version 2.

mod common;

use common::*;
use syncroh_core::crypto::sha384;
use syncroh_core::log::ENTRY_VERSION;

fn new_root(seed: u8) -> SigningKey {
    key(seed, "root")
}

/// A rotation from `old` to `new` on `parent`, signed by both.
fn rotation(parent: LogHash, old: &SigningKey, new: &SigningKey) -> Entry {
    let body = EntryBody::RootRotate {
        new_root: new.public(),
    };
    let mut entry = signed(parent, body, old);
    entry.sign(new).unwrap();
    entry
}

fn rotate(c: &mut Cluster, new: &SigningKey) -> Entry {
    let entry = rotation(c.log.head(), &c.root, new);
    assert_eq!(c.log.accept(entry.clone()).unwrap(), Accepted::Extended);
    entry
}

/// A spec on the head with admins h and m and `members` in `photos`, at the head's
/// `min_version`.
fn members(c: &Cluster, members: &[&Device]) -> ClusterSpec {
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let mut next = spec(c.log.head(), &all, &[&c.h, &c.m], members);
    next.min_version = c.log.head_spec().min_version;
    next
}

#[test]
fn rotation_signed_by_both_roots_moves_the_root() {
    let mut c = cluster();
    let new = new_root(20);
    assert_eq!(c.log.head_root(), fp(&c.root));
    let entry = rotate(&mut c, &new);
    assert_eq!(entry.version, 2);
    assert_eq!(c.log.head_root(), fp(&new));
    assert_eq!(c.log.cluster_id(), fp(&c.root));
    let decoded = Entry::from_bytes(&entry.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, entry);

    assert!(matches!(
        c.log.append(cert(&c.d1), &c.root),
        Err(LogError::UnauthorizedSigner { .. })
    ));
    c.log.append(cert(&c.d1), &new).unwrap();
    // Certificates the old root signed before the rotation stay valid.
    let next = members(&c, &[&c.d2]);
    c.log.apply(next, &c.m.key).unwrap();
    assert_eq!(c.log.current_spec().admins, set(&[&c.h, &c.m]));
    let old_signed = members(&c, &[&c.d3]);
    assert!(matches!(
        c.log.apply(old_signed, &c.root),
        Err(LogError::UnauthorizedSigner { .. })
    ));
}

#[test]
fn rotation_needs_both_roots() {
    let mut c = cluster();
    let new = new_root(20);
    let head = c.log.head();
    let body = EntryBody::RootRotate {
        new_root: new.public(),
    };
    for only in [&c.root, &new] {
        assert!(matches!(
            c.log.accept(signed(head, body.clone(), only)),
            Err(LogError::RotationNeedsBothRoots)
        ));
    }
    let mut stranger = signed(head, body.clone(), &c.root);
    stranger.sign(&c.h.key).unwrap();
    assert!(matches!(
        c.log.accept(stranger),
        Err(LogError::UnauthorizedSigner { .. })
    ));
    let mut version_one = rotation(head, &c.root, &new);
    version_one.version = 1;
    version_one.signatures = Default::default();
    version_one.sign(&c.root).unwrap();
    version_one.sign(&new).unwrap();
    assert!(matches!(
        c.log.accept(version_one),
        Err(LogError::NeedsVersion { needed: 2, .. })
    ));
    let to_itself = rotation(head, &c.root, &c.root);
    assert!(c.log.accept(to_itself).is_err());
    assert_eq!(c.log.head(), head);
}

/// The old root key counts as revoked from the rotation on: its entries that do not precede
/// the rotation are inert in either arrival order, and so is a merge built on one.
#[test]
fn old_root_entries_off_the_rotation_are_inert() {
    let mut c = cluster();
    let base = c.log.head();
    let prefix = all_entries(&c.log);
    let new = new_root(20);
    let rotated = rotate(&mut c, &new);
    let late = signed(base, EntryBody::AdminRevoke { device: c.m.fp() }, &c.root);
    assert_eq!(c.log.accept(late.clone()).unwrap(), Accepted::Inert);
    assert!(c.log.fork().is_none());
    assert_eq!(c.log.current_spec().admins, set(&[&c.h, &c.m]));
    assert_eq!(c.log.head(), rotated.hash().unwrap());

    let mut early = prefix.clone();
    early.extend([late.clone(), rotated.clone()]);
    let other = Log::verify_from_root(&fp(&c.root), &early).unwrap();
    assert_eq!(other.current_spec(), c.log.current_spec());
    assert_eq!(other.head(), c.log.head());
    assert!(other.fork().is_none());

    let mut merged = members(&c, &[&c.d1, &c.d2, &c.d3]);
    merged.admins = vec!["h".to_owned()];
    let merge = EntryBody::Merge {
        other_parent: late.hash().unwrap(),
        spec: merged,
    };
    let merge = signed(c.log.head(), merge, &c.h.key);
    assert_eq!(c.log.accept(merge).unwrap(), Accepted::Inert);
    assert_eq!(c.log.current_spec().admins, set(&[&c.h, &c.m]));
    assert_eq!(c.log.head(), rotated.hash().unwrap());

    // m, revoked only by the inert entry, still signs.
    let next = members(&c, &[&c.d1]);
    c.log.apply(next, &c.m.key).unwrap();
}

/// A merge takes the newest root of its two parents, whichever is named first.
#[test]
fn merge_keeps_the_rotated_root_from_either_parent() {
    let mut c = cluster();
    let base = c.log.head();
    let prefix = all_entries(&c.log);
    let new = new_root(20);
    let change = members(&c, &[&c.d1]);
    let changed = c.log.apply(change, &c.h.key).unwrap();
    let rotated = rotation(base, &c.root, &new);
    assert_eq!(c.log.accept(rotated.clone()).unwrap(), Accepted::Forked);

    let mut other = prefix;
    other.extend([rotated.clone(), changed.clone()]);
    let mut other = Log::verify_from_root(&fp(&c.root), &other).unwrap();
    assert_eq!(other.head(), rotated.hash().unwrap());

    for (log, other_parent) in [(&mut c.log, &rotated), (&mut other, &changed)] {
        let mut merged = log.head_spec();
        merged.min_version = 2;
        let merge = EntryBody::Merge {
            other_parent: other_parent.hash().unwrap(),
            spec: merged.clone(),
        };
        let by_old_root = signed(log.head(), merge.clone(), &c.root);
        assert!(matches!(
            log.accept(by_old_root),
            Err(LogError::UnauthorizedSigner { .. })
        ));
        log.append(merge, &c.h.key).unwrap();
        assert!(log.fork().is_none());
        assert_eq!(log.head_root(), fp(&new));
        log.append(cert(&c.d1), &new).unwrap();
    }
}

#[test]
fn competing_rotations_freeze_cluster_changes() {
    let mut c = cluster();
    let base = c.log.head();
    let (first, second) = (new_root(20), new_root(21));
    assert!(!c.log.competing_rotations());
    let a = rotate(&mut c, &first);
    let b = rotation(base, &c.root, &second);
    assert_eq!(c.log.accept(b.clone()).unwrap(), Accepted::Forked);
    assert!(c.log.fork().is_some());
    assert!(c.log.competing_rotations());

    let next = members(&c, &[&c.d1]);
    assert!(matches!(c.log.apply(next, &c.h.key), Err(LogError::Forked)));
    let mut merged = c.log.head_spec();
    merged.min_version = 2;
    let merge = EntryBody::Merge {
        other_parent: b.hash().unwrap(),
        spec: merged,
    };
    assert!(matches!(
        c.log.append(merge, &c.h.key),
        Err(LogError::CompetingRotations)
    ));
    assert_eq!(c.log.head(), a.hash().unwrap());
}

/// A holder of the leaked old root who rotates from before the old root's last entries cannot
/// make the real rotation inert: both stay live as competing rotations, which freeze.
#[test]
fn leaked_old_root_cannot_undo_a_rotation() {
    let mut c = cluster();
    let base = c.log.head();
    c.log.append(cert(&c.d1), &c.root).unwrap();
    let real = rotate(&mut c, &new_root(20));
    let leaked = rotation(base, &c.root, &new_root(21));
    assert_eq!(c.log.accept(leaked).unwrap(), Accepted::Forked);
    assert!(c.log.competing_rotations());
    assert_eq!(c.log.head(), real.hash().unwrap());
    assert_eq!(c.log.head_root(), fp(&new_root(20)));
    assert!(c.log.current_spec().admins.contains(&c.h.fp()));
}

#[test]
fn pins_to_the_genesis_root_and_to_rotated_roots_verify() {
    let mut c = cluster();
    let (first, second) = (new_root(20), new_root(21));
    rotate(&mut c, &first);
    let next = rotation(c.log.head(), &first, &second);
    assert_eq!(c.log.accept(next).unwrap(), Accepted::Extended);
    let entries = all_entries(&c.log);
    for pin in [&c.root, &first, &second] {
        let log = Log::verify_from_root(&fp(pin), &entries).unwrap();
        assert_eq!(log.head(), c.log.head());
        assert_eq!(log.head_root(), fp(&second));
        assert_eq!(log.cluster_id(), fp(&c.root));
    }
    assert!(matches!(
        Log::verify_from_root(&fp(&new_root(22)), &entries),
        Err(LogError::WrongRoot { .. })
    ));
    // A device pinned to a later root refuses a log that never reaches it.
    assert!(matches!(
        Log::verify_from_root(&fp(&second), &entries[..entries.len() - 1]),
        Err(LogError::WrongRoot { .. })
    ));
}

/// Entries an M1 build wrote keep their version, encoding and hash. The digest was taken from
/// the M1 code over this sequence of entries.
#[test]
fn version_one_entries_keep_their_encoding() {
    let mut c = cluster();
    let (_, _, b) = fork(&mut c);
    let merged = spec(
        c.log.head(),
        &[&c.h, &c.m, &c.d1, &c.d4, &c.d5],
        &[&c.h, &c.m],
        &[&c.d1, &c.d4, &c.d5],
    );
    let merge = EntryBody::Merge {
        other_parent: b.hash().unwrap(),
        spec: merged,
    };
    c.log.append(merge, &c.h.key).unwrap();
    c.log
        .append(EntryBody::AdminRevoke { device: c.m.fp() }, &c.h.key)
        .unwrap();
    let entries = all_entries(&c.log);
    assert!(entries.iter().all(|entry| entry.version == 1));
    let hashes: Vec<u8> = entries
        .iter()
        .flat_map(|entry| *entry.hash().unwrap().as_bytes())
        .collect();
    let digest: String = sha384(&[&hashes])
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        digest,
        "29c5cb7cd5127176c6bf1555e1ce05966ad19cf7c13a8a501925774def5e79b9\
         aea278f5821c7876fb493638e7c63e9e"
    );
    for entry in &entries {
        let decoded = Entry::from_bytes(&entry.to_bytes().unwrap()).unwrap();
        assert_eq!(&decoded, entry);
        if let EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. } = &decoded.body {
            assert_eq!(spec.min_version, 1);
        }
    }
    let replayed = Log::verify_from_root(&fp(&c.root), &entries).unwrap();
    assert_eq!(replayed.current_spec(), c.log.current_spec());
}

/// `min_version` is carried only by version-2 entries; it never goes down, and a rotation
/// raises it to 2.
#[test]
fn min_version_needs_entry_version_two() {
    assert_eq!(ENTRY_VERSION, 2);
    let mut c = cluster();
    let mut raised = members(&c, &[&c.d1]);
    raised.min_version = 2;
    let entry = c.log.apply(raised, &c.h.key).unwrap();
    assert_eq!(entry.version, 2);
    let decoded = Entry::from_bytes(&entry.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(c.log.head_spec().min_version, 2);

    let mut squeezed = entry.clone();
    squeezed.version = 1;
    let EntryBody::SpecUpdate { spec } = &mut squeezed.body else {
        unreachable!()
    };
    spec.min_version = 1;
    squeezed.signatures = Default::default();
    squeezed.sign(&c.h.key).unwrap();
    // The same spec at version 1 encodes without min_version and hashes differently.
    assert_ne!(squeezed.hash().unwrap(), entry.hash().unwrap());
    assert!(squeezed.to_bytes().unwrap().len() < entry.to_bytes().unwrap().len());

    let mut lowered = members(&c, &[&c.d2]);
    lowered.min_version = 1;
    assert!(matches!(
        c.log.apply(lowered, &c.h.key),
        Err(LogError::MinVersionLowered { from: 2, to: 1 })
    ));

    let mut d = cluster();
    rotate(&mut d, &new_root(20));
    assert_eq!(d.log.head_spec().min_version, 2);
    let kept = members(&d, &[&d.d1]);
    assert_eq!(d.log.apply(kept, &d.h.key).unwrap().version, 2);

    let files = |text: &str| SpecFiles {
        files: vec![SpecFile {
            name: "cluster.toml".to_owned(),
            contents: format!("format = 1\n{text}"),
        }],
    };
    assert_eq!(parse_spec_dir(&files("")).unwrap().min_version, 1);
    assert_eq!(
        parse_spec_dir(&files("min_version = 2\n"))
            .unwrap()
            .min_version,
        2
    );
    assert!(parse_spec_dir(&files("min_version = 0\n")).is_err());
}

/// The real rotation to R1 on the head, and a thief holding the old root who forks before it,
/// revokes m with the old root and rotates to its own R2. Returns (real, revoke, stolen).
fn thief(c: &mut Cluster) -> (Entry, Entry, Entry) {
    let base = c.log.head();
    let real = rotate(c, &new_root(20));
    let revoke = signed(base, EntryBody::AdminRevoke { device: c.m.fp() }, &c.root);
    let stolen = rotation(revoke.hash().unwrap(), &c.root, &new_root(21));
    c.log.accept(revoke.clone()).unwrap();
    c.log.accept(stolen.clone()).unwrap();
    (real, revoke, stolen)
}

/// A spec on `log`'s head with admins h and m and `members` in `photos`.
fn next_spec(c: &Cluster, log: &Log, members: &[&Device]) -> ClusterSpec {
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let mut next = spec(log.head(), &all, &[&c.h, &c.m], members);
    next.min_version = log.head_spec().min_version;
    next
}

/// On a device pinned to R1 the thief's old-root revocation and rotation are inert in either
/// arrival order: m stays an admin and nothing freezes. A device still pinned to the old root
/// sees competing rotations, as before.
#[test]
fn a_repinned_device_ignores_a_leaked_old_root() {
    let mut c = cluster();
    let prefix = all_entries(&c.log);
    let (real, revoke, stolen) = thief(&mut c);
    assert!(c.log.fork().is_some());
    assert!(c.log.competing_rotations());
    let frozen = next_spec(&c, &c.log, &[&c.d1]);
    assert!(matches!(
        c.log.apply(frozen, &c.h.key),
        Err(LogError::Forked)
    ));

    let mut backward = prefix;
    backward.extend([revoke, stolen, real.clone()]);
    for entries in [all_entries(&c.log), backward] {
        let mut repinned = Log::verify_from_root(&fp(&new_root(20)), &entries).unwrap();
        assert!(repinned.fork().is_none());
        assert!(!repinned.competing_rotations());
        assert_eq!(repinned.head(), real.hash().unwrap());
        assert_eq!(repinned.current_spec().admins, set(&[&c.h, &c.m]));
        let next = next_spec(&c, &repinned, &[&c.d1]);
        repinned.apply(next, &c.m.key).unwrap();
    }
}

/// The new root's merge of its branch with the thief's resolves the fork on both kinds of
/// device; on the re-pinned one the merged state comes from the trusted side.
#[test]
fn the_new_root_merges_away_a_competing_rotation() {
    let mut c = cluster();
    let (real, _, stolen) = thief(&mut c);
    let r1 = new_root(20);
    let mut repinned = Log::verify_from_root(&fp(&r1), &all_entries(&c.log)).unwrap();
    let merged = next_spec(&c, &repinned, &[&c.d1, &c.d2, &c.d3]);
    let mut without_m = merged.clone();
    without_m.admins = vec!["h".to_owned()];
    let merge = EntryBody::Merge {
        other_parent: stolen.hash().unwrap(),
        spec: merged,
    };
    // The thief's own merge, toward its rotation, has no effect where R1 is pinned.
    let thief_merge = EntryBody::Merge {
        other_parent: stolen.hash().unwrap(),
        spec: without_m,
    };
    let by_thief = signed(real.hash().unwrap(), thief_merge, &new_root(21));
    assert_eq!(repinned.accept(by_thief).unwrap(), Accepted::Inert);
    let by_old_root = signed(real.hash().unwrap(), merge.clone(), &c.root);
    assert!(matches!(
        repinned.accept(by_old_root),
        Err(LogError::CompetingRotations)
    ));
    let merge = signed(real.hash().unwrap(), merge, &r1);
    for log in [&mut c.log, &mut repinned] {
        assert_eq!(log.accept(merge.clone()).unwrap(), Accepted::Extended);
        assert!(log.fork().is_none());
        assert!(!log.competing_rotations());
        assert_eq!(log.head_root(), fp(&r1));
    }
    assert_eq!(repinned.current_spec().admins, set(&[&c.h, &c.m]));
    let next = next_spec(&c, &repinned, &[&c.d1]);
    repinned.apply(next, &c.m.key).unwrap();
}
