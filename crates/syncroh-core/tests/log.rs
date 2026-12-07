// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

mod common;

use common::*;
use syncroh_core::crypto::CryptoError;

#[test]
fn genesis_verifies_from_pinned_root() {
    let root = key(1, "root");
    let other = key(2, "root");
    let entry = genesis(&root);

    let log = Log::verify_from_root(&fp(&root), std::slice::from_ref(&entry)).unwrap();
    assert_eq!(log.head(), entry.hash().unwrap());
    assert_eq!(log.cluster_name(), "home");

    assert!(matches!(
        Log::verify_from_root(&fp(&other), std::slice::from_ref(&entry)),
        Err(LogError::WrongRoot { .. })
    ));

    let mut forged = Entry::new(LogHash::ZERO, entry.body.clone());
    forged.sign(&other).unwrap();
    assert!(matches!(
        Log::verify_from_root(&fp(&root), &[forged]),
        Err(LogError::UnauthorizedSigner { .. })
    ));

    let mut renamed = entry.clone();
    renamed.body = EntryBody::Genesis {
        root: root.public(),
        cluster_name: "renamed".to_owned(),
    };
    assert!(matches!(
        Log::verify_from_root(&fp(&root), &[renamed]),
        Err(LogError::Crypto(CryptoError::BadSignature(_)))
    ));

    let unsigned = Entry::new(LogHash::ZERO, entry.body.clone());
    assert!(matches!(
        Log::verify_from_root(&fp(&root), &[unsigned]),
        Err(LogError::Unsigned)
    ));

    let c = cluster();
    let replayed = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    assert_eq!(replayed.head(), c.log.head());
    assert_eq!(replayed.current_spec(), c.log.current_spec());
}

#[test]
fn admin_cert_requires_root() {
    let mut c = cluster();
    assert!(matches!(
        c.log.append(cert(&c.d1), &c.h.key),
        Err(LogError::UnauthorizedSigner { .. })
    ));

    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let promoted = spec(c.log.head(), &all, &[&c.h, &c.m, &c.d1], &[&c.d1]);
    assert!(matches!(
        c.log.apply(promoted, &c.h.key),
        Err(LogError::AdminNotCertified(name)) if name == "d1"
    ));

    let mismatched = EntryBody::AdminCert {
        device: c.d1.fp(),
        key: c.d2.key.public(),
    };
    assert!(matches!(
        c.log.append(mismatched, &c.root),
        Err(LogError::CertificateKeyMismatch(_))
    ));

    c.log.append(cert(&c.d1), &c.root).unwrap();
    let promoted = spec(c.log.head(), &all, &[&c.h, &c.m, &c.d1], &[&c.d1]);
    c.log.apply(promoted, &c.h.key).unwrap();
    assert_eq!(c.log.current_spec().admins, set(&[&c.h, &c.m, &c.d1]));
}

#[test]
fn entry_must_extend_head() {
    let mut c = cluster();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let unknown = LogHash::from_bytes([7; 48]);
    let orphan = signed(
        unknown,
        EntryBody::SpecUpdate {
            spec: spec(unknown, &all, &[&c.h, &c.m], &[&c.d1]),
        },
        &c.h.key,
    );
    assert!(matches!(
        c.log.accept(orphan),
        Err(LogError::UnknownParent(hash)) if hash == unknown
    ));

    let base = c.log.head();
    let child = signed(
        base,
        EntryBody::SpecUpdate {
            spec: spec(base, &all, &[&c.h, &c.m], &[&c.d1]),
        },
        &c.h.key,
    );
    assert_eq!(c.log.accept(child.clone()).unwrap(), Accepted::Extended);
    assert_eq!(c.log.head(), child.hash().unwrap());
    assert_eq!(c.log.accept(child.clone()).unwrap(), Accepted::AlreadyKnown);
    assert!(c.log.fork().is_none());

    let sibling = signed(
        base,
        EntryBody::SpecUpdate {
            spec: spec(base, &all, &[&c.h, &c.m], &[&c.d2]),
        },
        &c.m.key,
    );
    assert_eq!(c.log.accept(sibling.clone()).unwrap(), Accepted::Forked);
    assert_eq!(c.log.head(), child.hash().unwrap());
    let fork = c.log.fork().unwrap();
    assert_eq!(fork.other_heads, vec![sibling.hash().unwrap()]);
    assert_eq!(fork.common_ancestors, vec![base]);

    let next = spec(c.log.head(), &all, &[&c.h, &c.m], &[&c.d3]);
    assert!(matches!(c.log.apply(next, &c.h.key), Err(LogError::Forked)));
}

#[test]
fn fork_enforces_both_removals_no_additions() {
    let mut c = cluster();
    fork(&mut c);
    let effective = c.log.current_spec();
    let devices: BTreeSet<_> = effective.devices.keys().copied().collect();
    assert_eq!(devices, set(&[&c.h, &c.m, &c.d1]));
    assert_eq!(effective.folders["photos"].members, set(&[&c.d1]));
    assert_eq!(effective.admins, set(&[&c.h, &c.m]));
    assert!(!devices.contains(&c.d4.fp()) && !devices.contains(&c.d5.fp()));
}

#[test]
fn revoked_admin_cannot_readmit_itself_by_forking() {
    let mut c = cluster();
    let before = c.log.head();
    let revoke = EntryBody::AdminRevoke { device: c.m.fp() };
    let revoked = c.log.append(revoke, &c.h.key).unwrap();

    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let after = spec(c.log.head(), &all, &[&c.h], &[&c.d1]);
    assert!(matches!(
        c.log.apply(after, &c.m.key),
        Err(LogError::UnauthorizedSigner { .. })
    ));

    let readmit = spec(
        before,
        &[&c.h, &c.m, &c.d1, &c.d2, &c.d3, &c.x],
        &[&c.h, &c.m],
        &[&c.d1, &c.d2, &c.d3, &c.x],
    );
    let branch = signed(before, EntryBody::SpecUpdate { spec: readmit }, &c.m.key);
    assert_eq!(c.log.accept(branch.clone()).unwrap(), Accepted::Inert);
    assert!(c.log.fork().is_none());
    assert_eq!(c.log.head(), revoked.hash().unwrap());

    let effective = c.log.current_spec();
    assert_eq!(effective.admins, set(&[&c.h]));
    assert!(!effective.devices.contains_key(&c.x.fp()));
    assert!(!effective.folders["photos"].members.contains(&c.x.fp()));

    let tip = branch.hash().unwrap();
    let mut merged = spec(tip, &[&c.h, &c.m, &c.x], &[&c.h, &c.m], &[&c.x]);
    let merge = EntryBody::Merge {
        other_parent: c.log.head(),
        spec: merged.clone(),
    };
    assert!(matches!(
        c.log.accept(signed(tip, merge, &c.m.key)),
        Err(LogError::UnauthorizedSigner { .. })
    ));

    merged.base = Some(c.log.head());
    let merge = EntryBody::Merge {
        other_parent: tip,
        spec: merged,
    };
    assert!(matches!(
        c.log.append(merge, &c.h.key),
        Err(LogError::AdminNotCertified(name)) if name == "m"
    ));
}

#[test]
fn merge_entry_resolves_fork() {
    let mut c = cluster();
    let (base, a, b) = fork(&mut c);

    let mut other_order = all_entries(&c.log);
    let split = other_order
        .iter()
        .position(|e| e.hash().unwrap() == base)
        .unwrap()
        + 1;
    other_order.truncate(split);
    other_order.extend([b.clone(), a.clone()]);
    let mut other = Log::verify_from_root(&fp(&c.root), &other_order).unwrap();
    assert_eq!(other.head(), b.hash().unwrap());
    assert!(other.fork().is_some());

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
    let entry = c.log.append(merge, &c.h.key).unwrap();
    assert!(c.log.fork().is_none());
    assert_eq!(c.log.head(), entry.hash().unwrap());
    let effective = c.log.current_spec();
    assert_eq!(
        effective.folders["photos"].members,
        set(&[&c.d1, &c.d4, &c.d5])
    );

    assert_eq!(other.accept(entry).unwrap(), Accepted::Extended);
    assert!(other.fork().is_none());
    assert_eq!(other.current_spec(), effective);

    let next = spec(c.log.head(), &[&c.h, &c.m, &c.d1], &[&c.h, &c.m], &[&c.d1]);
    c.log.apply(next, &c.h.key).unwrap();
}

#[test]
fn apply_rejects_stale_base() {
    let mut c = cluster();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let old = c.log.head();
    c.log
        .apply(spec(old, &all, &[&c.h, &c.m], &[&c.d1]), &c.h.key)
        .unwrap();
    let head = c.log.head();

    let stale = spec(old, &all, &[&c.h, &c.m], &[&c.d2]);
    assert!(matches!(
        c.log.apply(stale, &c.h.key),
        Err(LogError::StaleBase { base, head: current }) if base == old && current == head
    ));

    let mut unbased = spec(head, &all, &[&c.h, &c.m], &[&c.d2]);
    unbased.base = None;
    assert!(matches!(
        c.log.apply(unbased, &c.h.key),
        Err(LogError::MissingBase)
    ));
    assert_eq!(c.log.head(), head);

    let exported = c.log.head_spec();
    assert_eq!(exported.base, Some(head));
    c.log.apply(exported, &c.h.key).unwrap();
}

#[test]
fn unknown_entry_version_rejected() {
    let mut c = cluster();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let body = EntryBody::SpecUpdate {
        spec: spec(c.log.head(), &all, &[&c.h, &c.m], &[&c.d1]),
    };

    let current = signed(c.log.head(), body.clone(), &c.h.key);
    let decoded = Entry::from_bytes(&current.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, current);

    let mut future = Entry::new(c.log.head(), body);
    future.version = 3;
    future.sign(&c.h.key).unwrap();
    assert!(matches!(
        c.log.accept(future.clone()),
        Err(LogError::UnknownVersion(3))
    ));
    assert!(matches!(
        Entry::from_bytes(&future.to_bytes().unwrap()),
        Err(LogError::UnknownVersion(3))
    ));

    let mut future_genesis = genesis(&c.root);
    future_genesis.version = 3;
    assert!(matches!(
        Log::verify_from_root(&fp(&c.root), &[future_genesis]),
        Err(LogError::UnknownVersion(3))
    ));

    let mut trailing = current.to_bytes().unwrap();
    trailing.push(0);
    assert!(matches!(
        Entry::from_bytes(&trailing),
        Err(LogError::TrailingBytes)
    ));
}

/// The log's `TombstoneAck` is retired (M2 decision 3): it is neither created nor accepted.
#[test]
fn tombstone_ack_entries_are_refused() {
    let root = key(1, "root");
    let mut log = Log::verify_from_root(&fp(&root), &[genesis(&root)]).unwrap();
    let body = EntryBody::TombstoneAck {
        device: fp(&root),
        folder: "photos".to_owned(),
        seq: 1,
    };
    assert!(matches!(
        log.append(body.clone(), &root),
        Err(LogError::Unsupported(_))
    ));
    let mut entry = Entry::new(log.head(), body);
    entry.sign(&root).unwrap();
    assert!(log.accept(entry).is_err());
}
