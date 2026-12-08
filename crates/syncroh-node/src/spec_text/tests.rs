// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use syncroh_core::crypto::Fingerprint;
use syncroh_core::spec::PolicyFile;

use super::*;

fn device(name: &str, byte: u8, groups: &[&str]) -> DeviceEntry {
    DeviceEntry {
        name: name.to_owned(),
        fingerprint: Fingerprint::from_bytes([byte; 48]),
        endpoint_id: [byte; 32],
        groups: names(groups),
    }
}

fn names(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn folder(id: &str, devices: &[&str], send_only: &[&str]) -> FolderEntry {
    FolderEntry {
        id: id.to_owned(),
        devices: names(devices),
        groups: Vec::new(),
        receive_only: Vec::new(),
        send_only: names(send_only),
    }
}

fn policy(name: &str, source: &str) -> PolicyFile {
    PolicyFile {
        name: name.to_owned(),
        source: source.to_owned(),
    }
}

/// Specs that differ in every way `diff` reports.
fn old_and_new() -> (ClusterSpec, ClusterSpec) {
    let old = ClusterSpec {
        format: 1,
        base: None,
        devices: vec![
            device("a", 1, &[]),
            device("b", 2, &["g1"]),
            device("nas", 3, &[]),
        ],
        admins: names(&["a", "nas"]),
        folders: vec![
            folder("docs", &["a", "phone"], &[]),
            folder("photos", &["a"], &[]),
            folder("old", &["a"], &[]),
        ],
        approvals: 1,
        policies: vec![policy("keep.cedar", "x"), policy("gone.cedar", "y")],
        min_version: 1,
        absence_limit_days: DEFAULT_ABSENCE_LIMIT_DAYS,
    };
    let mut b = device("b", 4, &["g2"]);
    b.endpoint_id = [5; 32];
    let new = ClusterSpec {
        devices: vec![device("a", 1, &[]), b, device("tablet", 6, &[])],
        admins: names(&["a", "b"]),
        folders: vec![
            folder("docs", &["a"], &[]),
            folder("photos", &["a", "laptop"], &["phone"]),
            folder("music", &["laptop", "phone"], &[]),
        ],
        approvals: 2,
        policies: vec![policy("keep.cedar", "z"), policy("new.cedar", "w")],
        min_version: 2,
        absence_limit_days: 30,
        ..old.clone()
    };
    (old, new)
}

/// The CLI lines of `cluster diff`, `cluster proposals` and `cluster approve`, pinned.
#[test]
fn cli_lines_cover_every_change() {
    let (old, new) = old_and_new();
    let fp = |byte| fingerprint_text(&Fingerprint::from_bytes([byte; 48]));
    let expected = vec![
        format!("~ device b fingerprint {} -> {}", fp(2), fp(4)),
        format!(
            "~ device b endpoint_id {} -> {}",
            "02".repeat(32),
            "05".repeat(32)
        ),
        "~ device b groups [\"g1\"] -> [\"g2\"]".to_owned(),
        format!("+ device tablet {}", fp(6)),
        "- device nas".to_owned(),
        "+ admin b".to_owned(),
        "- admin nas".to_owned(),
        "~ folder docs devices [\"a\", \"phone\"] -> [\"a\"]".to_owned(),
        "+ folder music devices=laptop,phone".to_owned(),
        "~ folder photos devices [\"a\"] -> [\"a\", \"laptop\"]".to_owned(),
        "~ folder photos send_only [] -> [\"phone\"]".to_owned(),
        "- folder old".to_owned(),
        "~ approvals 1 -> 2".to_owned(),
        "~ min_version 1 -> 2".to_owned(),
        format!("~ absence_limit_days {DEFAULT_ABSENCE_LIMIT_DAYS} -> 30"),
        "~ policy keep.cedar".to_owned(),
        "+ policy new.cedar".to_owned(),
        "- policy gone.cedar".to_owned(),
    ];
    assert_eq!(diff(&old, &new), expected);
    let revoke = |byte| EntryBody::AdminRevoke {
        device: Fingerprint::from_bytes([byte; 48]),
    };
    assert_eq!(
        proposal_changes(&old, &revoke(3)),
        vec!["- admin certificate of nas"]
    );
    assert_eq!(
        proposal_changes(&old, &revoke(9)),
        vec![format!("- admin certificate of {}", fp(9))]
    );
    let ack = EntryBody::TombstoneAck {
        device: Fingerprint::from_bytes([1; 48]),
        folder: "docs".to_owned(),
        seq: 1,
    };
    assert_eq!(
        proposal_changes(&old, &ack),
        vec!["tombstone acknowledgement"]
    );
    assert_eq!(
        proposal_changes(&old, &EntryBody::SpecUpdate { spec: new.clone() }),
        expected
    );
}

fn sentences(changes: &[SpecChange]) -> Vec<String> {
    changes.iter().map(SpecChange::sentence).collect()
}

/// The web UI's sentence for every change `cli_lines_cover_every_change` pins.
#[test]
fn sentences_cover_every_change() {
    let (old, new) = old_and_new();
    assert_eq!(
        sentences(&changes(&old, &new)),
        vec![
            "Change b's fingerprint",
            "Change b's endpoint ID",
            "Put b in group g2 and take b out of group g1",
            "Add device tablet",
            "Remove device nas",
            "Make b an admin",
            "Remove nas as an admin",
            "Remove phone from docs",
            "Share music with laptop and phone",
            "Add laptop to photos",
            "Make phone send-only in photos",
            "Stop sharing old",
            "Require 2 approvals",
            "Raise min_version to 2",
            "Set the absence limit to 30 days",
            "Change policy keep.cedar",
            "Add policy new.cedar",
            "Remove policy gone.cedar",
        ]
    );
    assert_eq!(
        SpecChange::Approvals { old: 2, new: 1 }.sentence(),
        "Require 1 approval"
    );
    assert_eq!(
        SpecChange::MinVersion { old: 2, new: 1 }.sentence(),
        "Lower min_version to 1"
    );
    let revoke = EntryBody::AdminRevoke {
        device: Fingerprint::from_bytes([3; 48]),
    };
    assert_eq!(
        sentences(&proposal_change_list(&old, &revoke)),
        vec!["Revoke nas's admin certificate"]
    );
    let ack = EntryBody::TombstoneAck {
        device: Fingerprint::from_bytes([1; 48]),
        folder: "docs".to_owned(),
        seq: 1,
    };
    assert_eq!(
        sentences(&proposal_change_list(&old, &ack)),
        vec!["Tombstone acknowledgement"]
    );
}

/// Group lists and receive-only members, which `old_and_new` leaves alone.
#[test]
fn sentences_for_groups_and_roles() {
    let shared = FolderEntry {
        groups: names(&["home"]),
        receive_only: names(&["tv"]),
        ..folder("films", &["nas"], &[])
    };
    assert_eq!(
        SpecChange::FolderAdded {
            folder: shared.clone()
        }
        .sentence(),
        "Share films with nas and group home; tv is receive-only"
    );
    assert_eq!(
        SpecChange::FolderAdded {
            folder: folder("empty", &[], &[])
        }
        .sentence(),
        "Add folder empty"
    );
    let list = |key, old: &[&str], new: &[&str]| SpecChange::FolderList {
        id: "films".to_owned(),
        key,
        old: names(old),
        new: names(new),
    };
    assert_eq!(
        list("groups", &["home"], &["kids", "work"]).sentence(),
        "Add groups kids and work to films and remove group home from films"
    );
    assert_eq!(
        list("receive_only", &["tv"], &[]).sentence(),
        "Make tv no longer receive-only in films"
    );
    assert_eq!(
        list("devices", &[], &["a", "b", "c"]).sentence(),
        "Add a, b and c to films"
    );
}
