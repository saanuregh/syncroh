// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

mod common;

use common::*;

/// h revokes m and applies three more updates; m then signs, on the entry before its
/// revocation, a spec that removes every member, and on top of it a revocation of h.
/// Returns both arrival orders of the entries and h's last update.
fn revoked_admin_strikes_back(c: &mut Cluster) -> (Vec<Entry>, Vec<Entry>, LogHash) {
    let before = c.log.head();
    let prefix = all_entries(&c.log);
    let mut honest = vec![
        c.log
            .append(EntryBody::AdminRevoke { device: c.m.fp() }, &c.h.key)
            .unwrap(),
    ];
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    for members in [[&c.d1, &c.d2], [&c.d2, &c.d3], [&c.d1, &c.d3]] {
        let next = spec(c.log.head(), &all, &[&c.h], &members);
        honest.push(c.log.apply(next, &c.h.key).unwrap());
    }
    let emptied = spec(before, &[&c.h, &c.m], &[&c.h, &c.m], &[]);
    let removal = signed(before, EntryBody::SpecUpdate { spec: emptied }, &c.m.key);
    let revoke_h = EntryBody::AdminRevoke { device: c.h.fp() };
    let revocation = signed(removal.hash().unwrap(), revoke_h, &c.m.key);
    assert_eq!(c.log.accept(removal.clone()).unwrap(), Accepted::Inert);
    assert_eq!(c.log.accept(revocation.clone()).unwrap(), Accepted::Inert);
    let mut forward = prefix.clone();
    forward.extend(honest.iter().cloned());
    forward.extend([removal.clone(), revocation.clone()]);
    let honest_head = c.log.head();
    let mut backward = prefix;
    backward.extend([removal, revocation]);
    backward.extend(honest);
    (forward, backward, honest_head)
}

#[test]
fn revoked_admin_cannot_remove_or_revoke_by_forking() {
    let mut c = cluster();
    let (_, _, honest_head) = revoked_admin_strikes_back(&mut c);

    assert!(c.log.fork().is_none());
    assert_eq!(c.log.head(), honest_head);
    let effective = c.log.current_spec();
    assert_eq!(effective.admins, set(&[&c.h]));
    assert_eq!(effective.folders["photos"].members, set(&[&c.d1, &c.d3]));

    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let next = spec(c.log.head(), &all, &[&c.h], &[&c.d2]);
    c.log.apply(next, &c.h.key).unwrap();
}

#[test]
fn outcome_is_independent_of_arrival_order() {
    let mut c = cluster();
    let (forward, backward, _) = revoked_admin_strikes_back(&mut c);
    let first = Log::verify_from_root(&fp(&c.root), &forward).unwrap();
    let second = Log::verify_from_root(&fp(&c.root), &backward).unwrap();
    assert_eq!(first.current_spec(), second.current_spec());
    assert_eq!(first.current_spec(), c.log.current_spec());
    assert_eq!(first.head(), second.head());
    assert_eq!(first.fork(), second.fork());
}

#[test]
fn mutual_revocation_revokes_both_until_root_resolves() {
    let mut c = cluster();
    let base = c.log.head();
    let revoke_m = c
        .log
        .append(EntryBody::AdminRevoke { device: c.m.fp() }, &c.h.key)
        .unwrap();
    let revoke_h = signed(base, EntryBody::AdminRevoke { device: c.h.fp() }, &c.m.key);
    assert_eq!(c.log.accept(revoke_h.clone()).unwrap(), Accepted::Inert);
    assert!(c.log.current_spec().admins.is_empty());
    assert_eq!(c.log.head(), base);
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let attempt = spec(base, &all, &[&c.h], &[&c.d1]);
    assert_eq!(
        c.log
            .accept(signed(
                base,
                EntryBody::SpecUpdate { spec: attempt },
                &c.h.key
            ))
            .unwrap(),
        Accepted::Inert
    );

    let (a, b) = (revoke_m.hash().unwrap(), revoke_h.hash().unwrap());
    let merge = EntryBody::Merge {
        other_parent: b,
        spec: spec(a, &all, &[], &[&c.d1, &c.d2, &c.d3]),
    };
    assert_eq!(
        c.log.accept(signed(a, merge, &c.root)).unwrap(),
        Accepted::Forked
    );
    assert!(c.log.fork().is_none());
    c.log.append(cert(&c.h), &c.root).unwrap();
    let restored = spec(c.log.head(), &all, &[&c.h], &[&c.d1]);
    c.log.apply(restored, &c.root).unwrap();
    assert_eq!(c.log.current_spec().admins, set(&[&c.h]));
    let next = spec(c.log.head(), &all, &[&c.h], &[&c.d2]);
    c.log.apply(next, &c.h.key).unwrap();
    assert_eq!(
        c.log.current_spec().folders["photos"].members,
        set(&[&c.d2])
    );
}

#[test]
fn root_revocation_is_absolute() {
    let mut c = cluster();
    let base = c.log.head();
    c.log
        .append(EntryBody::AdminRevoke { device: c.m.fp() }, &c.root)
        .unwrap();
    let revoke_h = signed(base, EntryBody::AdminRevoke { device: c.h.fp() }, &c.m.key);
    assert_eq!(c.log.accept(revoke_h).unwrap(), Accepted::Inert);
    assert_eq!(c.log.current_spec().admins, set(&[&c.h]));
}

#[test]
fn demotion_follows_fingerprints() {
    let mut c = cluster();
    c.log.append(cert(&c.d1), &c.root).unwrap();
    let old = Device {
        name: "old",
        key: key(3, "device"),
    };
    let renamed = Device {
        name: "m",
        key: key(4, "device"),
    };
    let swapped = [&c.h, &old, &renamed, &c.d2, &c.d3];
    let next = spec(c.log.head(), &swapped, &[&c.h, &renamed], &[&c.d2]);
    c.log.apply(next, &c.h.key).unwrap();
    assert_eq!(c.log.current_spec().admins, set(&[&c.h, &c.d1]));

    let repromote = spec(c.log.head(), &swapped, &[&c.h, &renamed, &old], &[&c.d2]);
    assert!(matches!(
        c.log.apply(repromote, &c.h.key),
        Err(LogError::AdminNotCertified(name)) if name == "old"
    ));
}

#[test]
fn merge_keeps_root_certificate_from_one_branch() {
    let mut c = cluster();
    let base = c.log.head();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    c.log
        .apply(spec(base, &all, &[&c.h, &c.m], &[&c.d1]), &c.h.key)
        .unwrap();
    let certified = signed(base, cert(&c.d1), &c.root);
    assert_eq!(c.log.accept(certified.clone()).unwrap(), Accepted::Forked);

    let merged = spec(c.log.head(), &all, &[&c.h, &c.m, &c.d1], &[&c.d1]);
    let merge = EntryBody::Merge {
        other_parent: certified.hash().unwrap(),
        spec: merged,
    };
    c.log.append(merge, &c.h.key).unwrap();
    assert!(c.log.fork().is_none());
    assert_eq!(c.log.current_spec().admins, set(&[&c.h, &c.m, &c.d1]));
}

#[test]
fn nested_snapshot_bytes_do_not_recurse() {
    let mut level = vec![1u8, 48];
    level.extend([0u8; 48]);
    level.extend([5u8, 48]);
    level.extend([0u8; 48]);
    level.push(1);
    let bytes: Vec<u8> = level
        .iter()
        .copied()
        .cycle()
        .take(level.len() * 20_000)
        .collect();
    let decoded = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || Entry::from_bytes(&bytes).is_err())
        .unwrap()
        .join()
        .unwrap();
    assert!(decoded);
}

#[test]
fn side_branches_are_capped() {
    let mut c = cluster();
    let base = c.log.head();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    c.log
        .apply(spec(base, &all, &[&c.h, &c.m], &[&c.d1]), &c.h.key)
        .unwrap();
    let mut parent = base;
    for _ in 0..syncroh_core::log::MAX_SIDE_ENTRIES {
        let entry = signed(parent, cert(&c.d1), &c.root);
        c.log.accept(entry.clone()).unwrap();
        parent = entry.hash().unwrap();
    }
    assert!(matches!(
        c.log.accept(signed(parent, cert(&c.d1), &c.root)),
        Err(LogError::TooManySideEntries)
    ));
}
