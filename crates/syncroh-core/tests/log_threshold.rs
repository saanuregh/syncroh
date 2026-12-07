// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Approval thresholds (plan M2 decisions 10-12) and the liveness of multi-signed entries.

mod common;

use common::*;
use syncroh_core::log::Approvals;
use syncroh_core::spec::{DeviceEntry, PolicyFile};

/// The common cluster with `d1` certified as a third admin and `approvals = m`, applied by
/// the root; above 1 that entry is version 2 and raises `min_version`. `d2` is receive-only in `photos`, `d3` is in group `g`, and the
/// spec holds one policy file.
fn approvals_cluster(m: u32) -> Cluster {
    let mut c = cluster();
    c.log.append(cert(&c.d1), &c.root).unwrap();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let mut next = spec(
        c.log.head(),
        &all,
        &[&c.h, &c.m, &c.d1],
        &[&c.d1, &c.d2, &c.d3],
    );
    next.approvals = m;
    next.folders[0].receive_only = vec!["d2".to_owned()];
    next.devices[4].groups = vec!["g".to_owned()];
    next.policies = vec![PolicyFile {
        name: "base.cedar".to_owned(),
        source: "permit(principal, action, resource);".to_owned(),
    }];
    let entry = c.log.apply(next, &c.root).unwrap();
    assert_eq!(entry.version, if m > 1 { 2 } else { 1 });
    c
}

fn device_entry(c: &Cluster, device: &Device) -> DeviceEntry {
    spec(c.log.head(), &[device], &[], &[]).devices.remove(0)
}

/// The head's spec changed by `edit`, as an entry on the head signed by `signers`.
fn update(c: &Cluster, edit: impl FnOnce(&mut ClusterSpec), signers: &[&SigningKey]) -> Entry {
    let mut next = c.log.head_spec();
    edit(&mut next);
    let body = EntryBody::SpecUpdate { spec: next };
    sign_all(c.log.next_entry(body).unwrap(), signers)
}

fn sign_all(mut entry: Entry, signers: &[&SigningKey]) -> Entry {
    for signer in signers {
        entry.sign(signer).unwrap();
    }
    entry
}

fn revoke(c: &Cluster, device: &Device, signers: &[&SigningKey]) -> Entry {
    let body = EntryBody::AdminRevoke {
        device: device.fp(),
    };
    sign_all(c.log.next_entry(body).unwrap(), signers)
}

fn drop_name(list: &mut Vec<String>, name: &str) {
    list.retain(|item| item != name);
}

#[test]
fn required_approvals_by_kind_of_change() {
    let c = approvals_cluster(2);
    let d4 = device_entry(&c, &c.d4);
    let d4_again = d4.clone();
    type Edit = Box<dyn FnOnce(&mut ClusterSpec)>;
    let cases: Vec<(&str, Edit, usize)> = vec![
        (
            "remove a device",
            Box::new(|s| {
                s.devices.retain(|d| d.name != "d3");
                drop_name(&mut s.folders[0].devices, "d3");
            }),
            1,
        ),
        (
            "remove a receive-only device with its receive_only entry",
            Box::new(|s| {
                s.devices.retain(|d| d.name != "d2");
                drop_name(&mut s.folders[0].devices, "d2");
                s.folders[0].receive_only.clear();
            }),
            1,
        ),
        (
            "remove an admin",
            Box::new(|s| drop_name(&mut s.admins, "m")),
            2,
        ),
        (
            "remove a device that is an admin",
            Box::new(|s| {
                s.devices.retain(|d| d.name != "m");
                drop_name(&mut s.admins, "m");
            }),
            2,
        ),
        (
            "remove two admins: no easier than one",
            Box::new(|s| {
                drop_name(&mut s.admins, "m");
                drop_name(&mut s.admins, "d1");
            }),
            2,
        ),
        (
            "remove an admin and add a device",
            Box::new(move |s| {
                drop_name(&mut s.admins, "m");
                s.devices.push(d4_again);
            }),
            2,
        ),
        (
            "remove a folder member",
            Box::new(|s| drop_name(&mut s.folders[0].devices, "d1")),
            1,
        ),
        ("remove a folder", Box::new(|s| s.folders.clear()), 1),
        ("add a device", Box::new(move |s| s.devices.push(d4)), 2),
        (
            "remove receive_only from a member",
            Box::new(|s| s.folders[0].receive_only.clear()),
            2,
        ),
        (
            "add receive_only",
            Box::new(|s| s.folders[0].receive_only.push("d1".to_owned())),
            2,
        ),
        ("delete a policy file", Box::new(|s| s.policies.clear()), 2),
        (
            "change a policy file",
            Box::new(|s| s.policies[0].source = "forbid(principal, action, resource);".into()),
            2,
        ),
        ("lower approvals", Box::new(|s| s.approvals = 1), 2),
        ("raise approvals", Box::new(|s| s.approvals = 3), 2),
        (
            "change a device's groups",
            Box::new(|s| s.devices[4].groups.clear()),
            2,
        ),
        (
            "remove a device and change another's groups",
            Box::new(|s| {
                s.devices.retain(|d| d.name != "d2");
                drop_name(&mut s.folders[0].devices, "d2");
                s.folders[0].receive_only.clear();
                s.devices[3].groups.clear();
            }),
            2,
        ),
    ];
    for (case, edit, required) in cases {
        let entry = update(&c, edit, &[&c.h.key]);
        assert_eq!(entry.version, 2, "{case}");
        let approvals = c.log.check_proposal(&entry).unwrap();
        assert_eq!(
            approvals,
            Approvals {
                signed: 1,
                required,
                root_signed: false
            },
            "{case}"
        );
        assert_eq!(approvals.complete(), required == 1, "{case}");
        let mut log = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
        match log.accept(entry) {
            Ok(Accepted::Extended) => assert_eq!(required, 1, "{case}"),
            Err(LogError::NeedsApprovals {
                signed: 1,
                required: 2,
                ..
            }) => assert_eq!(required, 2, "{case}"),
            other => panic!("{case}: {other:?}"),
        }
    }
}

#[test]
fn second_admin_completes_a_grant() {
    let mut c = approvals_cluster(2);
    let d4 = device_entry(&c, &c.d4);
    let mut entry = update(&c, |s| s.devices.push(d4), &[&c.h.key]);
    assert_eq!(c.log.check_proposal(&entry).unwrap().missing(), 1);
    // Signatures are outside the hash, so the co-signed entry is the same proposal.
    let id = entry.hash().unwrap();
    entry.sign(&c.m.key).unwrap();
    assert_eq!(entry.hash().unwrap(), id);
    assert!(c.log.check_proposal(&entry).unwrap().complete());
    assert_eq!(c.log.accept(entry).unwrap(), Accepted::Extended);
    assert_eq!(c.log.head_spec().min_version, 2);

    // A signer that is no admin is refused outright, and a stale proposal is reported.
    let stale = update(&c, |s| s.approvals = 1, &[&c.h.key]);
    let by_member = update(&c, |s| s.approvals = 1, &[&c.d2.key]);
    assert!(matches!(
        c.log.check_proposal(&by_member),
        Err(LogError::UnauthorizedSigner { .. })
    ));
    c.log
        .apply(c.log.head_spec(), &c.root)
        .expect("the root alone applies anything");
    assert!(matches!(
        c.log.check_proposal(&stale),
        Err(LogError::NotOnHead(_))
    ));
}

/// Three admins, approvals 2: demoting one in the spec needs both others, the target's own
/// signature does not count, and the root alone suffices. With two admins, min(M, 2 - 1)
/// is the one other admin.
#[test]
fn demoting_an_admin_in_the_spec_needs_other_admins() {
    let c = approvals_cluster(2);
    let demote = |s: &mut ClusterSpec| drop_name(&mut s.admins, "m");
    for signers in [vec![&c.h.key], vec![&c.h.key, &c.m.key]] {
        let entry = update(&c, demote, &signers);
        let approvals = c.log.check_proposal(&entry).unwrap();
        assert_eq!((approvals.signed, approvals.required), (1, 2));
        let mut log = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
        assert!(matches!(
            log.accept(entry),
            Err(LogError::NeedsApprovals { .. })
        ));
    }
    let by_root = update(&c, demote, &[&c.root]);
    assert!(c.log.check_proposal(&by_root).unwrap().complete());
    let mut log = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    let by_others = update(&c, demote, &[&c.h.key, &c.d1.key]);
    assert_eq!(log.accept(by_others).unwrap(), Accepted::Extended);
    assert_eq!(log.current_spec().admins, set(&[&c.h, &c.d1]));

    // Two admins left, approvals 2: the one other admin suffices.
    let next = update_on(&log, |s| drop_name(&mut s.admins, "d1"), &[&c.h.key]);
    assert_eq!(log.accept(next).unwrap(), Accepted::Extended);
    assert_eq!(log.current_spec().admins, set(&[&c.h]));
    // The last admin removing itself leaves nobody to approve: only the root may.
    let last = update_on(&log, |s| drop_name(&mut s.admins, "h"), &[&c.h.key]);
    assert!(matches!(
        log.accept(last),
        Err(LogError::NeedsApprovals {
            required: 1,
            signed: 0,
            ..
        })
    ));
}

fn update_on(log: &Log, edit: impl FnOnce(&mut ClusterSpec), signers: &[&SigningKey]) -> Entry {
    let mut next = log.head_spec();
    edit(&mut next);
    let body = EntryBody::SpecUpdate { spec: next };
    sign_all(log.next_entry(body).unwrap(), signers)
}

#[test]
fn revoking_an_admin_needs_other_admins() {
    let c = approvals_cluster(2);
    let by_target = revoke(&c, &c.m, &[&c.h.key, &c.m.key]);
    assert_eq!(
        c.log.check_proposal(&by_target).unwrap(),
        Approvals {
            signed: 1,
            required: 2,
            root_signed: false
        }
    );
    let mut log = Log::verify_from_root(&fp(&c.root), &all_entries(&c.log)).unwrap();
    assert!(matches!(
        log.accept(by_target),
        Err(LogError::NeedsApprovals { .. })
    ));
    let by_others = revoke(&c, &c.m, &[&c.h.key, &c.d1.key]);
    assert_eq!(log.accept(by_others).unwrap(), Accepted::Extended);
    assert_eq!(log.current_spec().admins, set(&[&c.h, &c.d1]));

    // Three admins and approvals 3: the two others suffice (min(M, admins - 1)).
    let c = approvals_cluster(3);
    let entry = revoke(&c, &c.m, &[&c.h.key, &c.d1.key]);
    assert!(c.log.check_proposal(&entry).unwrap().complete());
    // The root alone suffices too.
    let by_root = revoke(&c, &c.m, &[&c.root]);
    assert!(c.log.check_proposal(&by_root).unwrap().complete());
}

#[test]
fn revoking_a_certificate_without_the_admin_role_needs_one_admin() {
    let mut c = approvals_cluster(2);
    c.log.append(cert(&c.d2), &c.root).unwrap();
    let entry = revoke(&c, &c.d2, &[&c.h.key]);
    assert_eq!(c.log.check_proposal(&entry).unwrap().required, 1);
    assert_eq!(c.log.accept(entry).unwrap(), Accepted::Extended);
}

#[test]
fn fewer_admins_than_approvals_leaves_grants_to_the_root() {
    let mut c = approvals_cluster(4);
    let d4 = device_entry(&c, &c.d4);
    let all_admins = [&c.h.key, &c.m.key, &c.d1.key];
    let grant = update(&c, |s| s.devices.push(d4.clone()), &all_admins);
    assert!(matches!(
        c.log.accept(grant),
        Err(LogError::NeedsApprovals {
            signed: 3,
            required: 4,
            ..
        })
    ));
    let by_root = update(&c, |s| s.devices.push(d4), &[&c.root]);
    assert_eq!(c.log.accept(by_root).unwrap(), Accepted::Extended);
    let removal = update(&c, |s| s.folders.clear(), &[&c.m.key]);
    assert_eq!(c.log.accept(removal).unwrap(), Accepted::Extended);
}

/// An M1 log may hold `approvals = 2` in a version-1 entry, with single-signed version-1
/// entries after it; they still verify, and only entries created now follow the threshold.
#[test]
fn version_one_entries_keep_the_m1_rule() {
    let mut c = cluster();
    c.log.append(cert(&c.d1), &c.root).unwrap();
    let all = [&c.h, &c.m, &c.d1, &c.d2, &c.d3];
    let mut raised = spec(c.log.head(), &all, &[&c.h, &c.m, &c.d1], &[&c.d1]);
    raised.approvals = 2;
    let m1_raise = signed(
        c.log.head(),
        EntryBody::SpecUpdate { spec: raised },
        &c.root,
    );
    assert_eq!(m1_raise.version, 1);
    assert_eq!(c.log.accept(m1_raise).unwrap(), Accepted::Extended);
    assert_eq!(c.log.head_spec().min_version, 1);
    let d4 = device_entry(&c, &c.d4);
    let mut next = c.log.head_spec();
    next.devices.push(d4);
    let m1 = signed(c.log.head(), EntryBody::SpecUpdate { spec: next }, &c.h.key);
    assert_eq!(m1.version, 1);
    assert_eq!(c.log.accept(m1.clone()).unwrap(), Accepted::Extended);
    let entries = all_entries(&c.log);
    let again = Log::verify_from_root(&fp(&c.root), &entries).unwrap();
    assert_eq!(again.head(), m1.hash().unwrap());
    let decoded = Entry::from_bytes(&m1.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded.hash().unwrap(), m1.hash().unwrap());

    // Once a version-2 entry raised min_version, even a version-1 revocation is held to it.
    let removal = update(&c, |s| s.folders.clear(), &[&c.h.key]);
    assert_eq!(c.log.accept(removal).unwrap(), Accepted::Extended);
    assert_eq!(c.log.head_spec().min_version, 2);
    let body = EntryBody::AdminRevoke { device: c.m.fp() };
    let m1_revoke = signed(c.log.head(), body, &c.h.key);
    assert_eq!(m1_revoke.version, 1);
    assert!(matches!(
        c.log.accept(m1_revoke),
        Err(LogError::NeedsApprovals { .. })
    ));
}

/// Raising `approvals` above 1 takes a version-2 entry that raises `min_version`, so one admin
/// cannot later skip the threshold with a version-1 entry, such as one lowering it again.
#[test]
fn raising_approvals_holds_later_entries_to_the_threshold() {
    let mut c = cluster();
    let mut raised = c.log.head_spec();
    raised.approvals = 2;
    let entry = c.log.apply(raised, &c.h.key).unwrap();
    assert_eq!(entry.version, 2);
    assert_eq!(c.log.head_spec().min_version, 2);

    let mut lowered = c.log.head_spec();
    lowered.approvals = 1;
    lowered.min_version = 1;
    let crafted = signed(
        c.log.head(),
        EntryBody::SpecUpdate { spec: lowered },
        &c.h.key,
    );
    assert_eq!(crafted.version, 1);
    assert!(c.log.accept(crafted).is_err());
    assert_eq!(c.log.head(), entry.hash().unwrap());
}

/// `cluster.toml` with `approvals` above 1 raises `min_version`, as `send_only` does, and a
/// spec that keeps it at 1 is invalid.
#[test]
fn approvals_above_one_need_min_version_2() {
    let c = cluster();
    let text = format!("format = 1\nbase = \"{}\"\napprovals = 2\n", c.log.head());
    let files = SpecFiles {
        files: vec![SpecFile {
            name: "cluster.toml".to_owned(),
            contents: text,
        }],
    };
    let parsed = parse_spec_dir(&files).unwrap();
    assert_eq!(parsed.min_version, 2);
    let mut spec = parsed;
    spec.min_version = 1;
    assert!(spec.validate().is_err());
}

#[test]
fn approvals_one_creates_version_one_entries() {
    let c = cluster();
    let entry = update(&c, |s| s.folders.clear(), &[&c.h.key]);
    assert_eq!(entry.version, 1);
    assert_eq!(entry.body.needed_version(), 1);
}

/// Entry `grant` signed by `signers` on the base, then a root revocation of `m` on the same
/// base. Returns the log and `grant`'s hash.
fn grant_then_revoke(signers: &[&str]) -> (Log, LogHash, LogHash) {
    let mut c = approvals_cluster(2);
    let d4 = device_entry(&c, &c.d4);
    let base = c.log.head();
    let keys: Vec<&SigningKey> = signers
        .iter()
        .map(|name| match *name {
            "h" => &c.h.key,
            "m" => &c.m.key,
            _ => &c.d1.key,
        })
        .collect();
    let grant = update(&c, |s| s.devices.push(d4), &keys);
    assert_eq!(c.log.accept(grant.clone()).unwrap(), Accepted::Extended);
    let revocation = signed(base, EntryBody::AdminRevoke { device: c.m.fp() }, &c.root);
    c.log.accept(revocation.clone()).unwrap();
    (c.log, grant.hash().unwrap(), revocation.hash().unwrap())
}

#[test]
fn entry_stays_live_while_enough_signers_are_unrevoked() {
    let (log, grant, _) = grant_then_revoke(&["h", "m", "d1"]);
    assert!(log.heads().contains(&grant));
    assert!(log.fork().is_some());

    let (log, grant, revocation) = grant_then_revoke(&["h", "m"]);
    assert!(!log.heads().contains(&grant));
    assert!(log.fork().is_none());
    assert_eq!(log.head(), revocation);
}

#[test]
fn approvals_above_the_admin_count_parse() {
    let c = cluster();
    let mut text = c.log.head_spec();
    text.approvals = 5;
    text.min_version = 2;
    text.validate().unwrap();
    text.approvals = 0;
    assert!(text.validate().is_err());
}

#[test]
fn merge_needs_the_threshold() {
    let mut c = approvals_cluster(2);
    let base = c.log.head();
    let a = update(
        &c,
        |s| drop_name(&mut s.folders[0].devices, "d3"),
        &[&c.root],
    );
    let mut other = c.log.head_spec();
    drop_name(&mut other.folders[0].devices, "d1");
    other.min_version = 2;
    let b = sign_all(
        Entry::new(base, EntryBody::SpecUpdate { spec: other }),
        &[&c.root],
    );
    c.log.accept(a.clone()).unwrap();
    assert_eq!(c.log.accept(b.clone()).unwrap(), Accepted::Forked);
    let mut merged = c.log.head_spec();
    merged.folders[0].devices = vec!["d2".to_owned()];
    let body = EntryBody::Merge {
        other_parent: if c.log.head() == a.hash().unwrap() {
            b.hash().unwrap()
        } else {
            a.hash().unwrap()
        },
        spec: merged,
    };
    let by_one = sign_all(c.log.next_entry(body.clone()).unwrap(), &[&c.h.key]);
    assert_eq!(c.log.check_proposal(&by_one).unwrap().required, 2);
    let by_two = sign_all(c.log.next_entry(body).unwrap(), &[&c.h.key, &c.m.key]);
    assert_eq!(c.log.accept(by_two).unwrap(), Accepted::Extended);
    assert!(c.log.fork().is_none());
}
