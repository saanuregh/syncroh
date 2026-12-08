// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Proposals between admins (plan M2 decisions 10-12): admins `a` and `b`, member `c`,
//! `approvals = 2`.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::future::Future;
use std::time::Instant;

use node_support::*;
use syncroh_node::node::ApplyOutcome;
use syncroh_node::proposals::{
    Admitted, MAX_OPEN_PER_PROPOSER, PROPOSAL_LIFETIME_S, Proposal, ProposalError, admit, now_s,
};
use syncroh_node::syncroh_core::spec::FolderEntry;

fn two_admin_cluster(a: &Device, b: &Device, c: &Device) -> Cluster {
    let members = [a.member(), b.member(), c.member()];
    let mut cluster = Cluster::with_admins(
        1,
        &members,
        &[("photos", &["a", "b", "c"])],
        &[("a", a), ("b", b)],
    );
    let mut next = cluster.log.head_spec();
    next.approvals = 2;
    cluster.log.apply(next, &cluster.root).unwrap();
    cluster
}

fn with_folder(spec: &ClusterSpec, id: &str) -> ClusterSpec {
    let mut next = spec.clone();
    next.folders.push(FolderEntry {
        id: id.to_owned(),
        devices: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        groups: Vec::new(),
        receive_only: Vec::new(),
        send_only: Vec::new(),
    });
    next
}

async fn eventually<F: Future<Output = bool>>(what: &str, mut check: impl FnMut() -> F) {
    let deadline = Instant::now() + WAIT;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Three running nodes that have all exchanged hellos with `a`, `b` with `c` too.
async fn start_three(a: &Device, b: &Device, c: &Device, cluster: &Cluster) -> [Node; 3] {
    for device in [a, b, c] {
        device.write_config(&cluster.root_fp(), &["photos"]);
    }
    let nodes = [
        a.start(cluster).await.unwrap(),
        b.start(cluster).await.unwrap(),
        c.start(cluster).await.unwrap(),
    ];
    introduce(a, &nodes[0], b, &nodes[1]);
    introduce(a, &nodes[0], c, &nodes[2]);
    introduce(b, &nodes[1], c, &nodes[2]);
    for node in &nodes {
        sync(node).await;
    }
    for node in &nodes {
        eventually("every node is connected to both others", || async {
            node.status().await.unwrap().peers.len() == 2
        })
        .await;
    }
    nodes
}

async fn open_ids(node: &Node) -> Vec<LogHash> {
    let proposals = node.proposals().await.unwrap();
    proposals.iter().map(|(p, _)| p.id().unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_admin_approves_and_the_change_reaches_every_device() {
    let (a, b, c) = (
        Device::new("a", 11),
        Device::new("b", 12),
        Device::new("c", 13),
    );
    let cluster = two_admin_cluster(&a, &b, &c);
    let [node_a, node_b, node_c] = start_three(&a, &b, &c, &cluster).await;

    let head = node_a.log().await.unwrap().head_spec();
    let ApplyOutcome::Proposed(proposal, approvals) = node_a
        .apply_or_propose(with_folder(&head, "docs"))
        .await
        .unwrap()
    else {
        panic!("one admin's signature applied a grant");
    };
    assert_eq!((approvals.signed, approvals.required), (1, 2));
    let id = proposal.id().unwrap();
    assert_eq!(proposal.proposer(), Some(a.fp()));
    eventually("b holds the proposal", || async {
        open_ids(&node_b).await == vec![id]
    })
    .await;
    assert!(
        open_ids(&node_c).await.is_empty(),
        "a member got a proposal"
    );
    assert!(matches!(
        node_c.approve(id).await,
        Err(NodeError::Transport(_))
    ));

    let ApplyOutcome::Applied(entry) = node_b.approve(id).await.unwrap() else {
        panic!("the second approval did not apply the change");
    };
    assert_eq!(entry.hash().unwrap(), id);
    assert_eq!(entry.signatures.entries().len(), 2);
    for node in [&node_a, &node_c] {
        eventually("the change reaches every device", || async {
            node.log().await.unwrap().head() == id
        })
        .await;
    }
    assert!(node_c.log().await.unwrap().head_spec().folders.len() == 2);
    eventually("a drops the applied proposal", || async {
        open_ids(&node_a).await.is_empty()
    })
    .await;
    assert!(open_ids(&node_b).await.is_empty());

    for node in [node_a, node_b, node_c] {
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_is_dropped_when_the_head_moves() {
    let (a, b, c) = (
        Device::new("a", 21),
        Device::new("b", 22),
        Device::new("c", 23),
    );
    let cluster = two_admin_cluster(&a, &b, &c);
    let [node_a, node_b, node_c] = start_three(&a, &b, &c, &cluster).await;

    let head = node_a.log().await.unwrap().head_spec();
    let ApplyOutcome::Proposed(proposal, _) = node_a
        .apply_or_propose(with_folder(&head, "docs"))
        .await
        .unwrap()
    else {
        panic!("one admin's signature applied a grant");
    };
    let id = proposal.id().unwrap();
    eventually("b holds the proposal", || async {
        open_ids(&node_b).await == vec![id]
    })
    .await;

    // A removal needs one admin, so it applies at once and moves the head.
    let mut removal = head.clone();
    removal.folders[0].devices.retain(|name| name != "c");
    let ApplyOutcome::Applied(moved) = node_a.apply_or_propose(removal).await.unwrap() else {
        panic!("a removal needed more than one approval");
    };
    assert!(open_ids(&node_a).await.is_empty());
    eventually("b takes the new head", || async {
        node_b.log().await.unwrap().head() == moved.hash().unwrap()
    })
    .await;
    assert!(open_ids(&node_b).await.is_empty());
    assert!(node_b.approve(id).await.is_err());

    for node in [node_a, node_b, node_c] {
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_proposal_is_dropped() {
    let (a, b, c) = (
        Device::new("a", 31),
        Device::new("b", 32),
        Device::new("c", 33),
    );
    let cluster = two_admin_cluster(&a, &b, &c);
    let a_key = a.keys().signing_key().unwrap();
    let head = cluster.log.head_spec();
    let mut entry = cluster
        .log
        .next_entry(EntryBody::SpecUpdate {
            spec: with_folder(&head, "docs"),
        })
        .unwrap();
    entry.sign(&a_key).unwrap();
    let old = Proposal::new(entry, now_s() - PROPOSAL_LIFETIME_S - 60);

    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&cluster.entries()).unwrap();
    store.put_proposal(&old).unwrap();
    drop(store);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let node = a.launch().await.unwrap();
    assert!(node.proposals().await.unwrap().is_empty());
    node.stop().await.unwrap();
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    assert!(store.proposals().unwrap().is_empty());
}

/// The checks every received proposal goes through, at a chosen time.
#[test]
fn received_proposals_are_checked() {
    let (a, b, c) = (
        Device::new("a", 41),
        Device::new("b", 42),
        Device::new("c", 43),
    );
    let cluster = two_admin_cluster(&a, &b, &c);
    let keys = [&a, &b, &c].map(|device| device.keys().signing_key().unwrap());
    let head = cluster.log.head_spec();
    let proposal_by = |key: &SigningKey, folder: &str, now: u64| {
        let body = EntryBody::SpecUpdate {
            spec: with_folder(&head, folder),
        };
        let mut entry = cluster.log.next_entry(body).unwrap();
        entry.sign(key).unwrap();
        Proposal::new(entry, now)
    };
    let now = 1_000_000_000;
    let fresh = proposal_by(&keys[0], "docs", now);
    let Admitted::Open(stored, approvals) = admit(&cluster.log, &[], fresh.clone(), now).unwrap()
    else {
        panic!("a fresh proposal was not taken");
    };
    assert_eq!(approvals.missing(), 1);
    assert!(matches!(
        admit(
            &cluster.log,
            std::slice::from_ref(&stored),
            fresh.clone(),
            now
        )
        .unwrap(),
        Admitted::Unchanged
    ));

    let late = now + PROPOSAL_LIFETIME_S;
    assert!(matches!(
        admit(&cluster.log, &[], fresh.clone(), late),
        Err(ProposalError::Expired)
    ));
    let mut stretched = fresh.clone();
    stretched.expires_s += 1;
    assert!(matches!(
        admit(&cluster.log, &[], stretched, now),
        Err(ProposalError::BadLifetime)
    ));
    let future = proposal_by(&keys[0], "docs", now + 3600);
    assert!(matches!(
        admit(&cluster.log, &[], future, now),
        Err(ProposalError::FromTheFuture)
    ));
    let by_member = proposal_by(&keys[2], "docs", now);
    assert!(admit(&cluster.log, &[], by_member, now).is_err());

    let open: Vec<Proposal> = (0..MAX_OPEN_PER_PROPOSER)
        .map(|i| proposal_by(&keys[0], &format!("f{i}"), now))
        .collect();
    assert!(matches!(
        admit(&cluster.log, &open, proposal_by(&keys[0], "more", now), now),
        Err(ProposalError::TooMany(_))
    ));
    assert!(admit(&cluster.log, &open, proposal_by(&keys[1], "more", now), now).is_ok());

    let mut cosigned = fresh.clone();
    cosigned.entry.sign(&keys[1]).unwrap();
    let Admitted::Complete(entry) = admit(&cluster.log, &[stored], cosigned, now).unwrap() else {
        panic!("two admins did not complete the proposal");
    };
    assert_eq!(entry.signatures.entries().len(), 2);
}

/// A proposal made right after the log change it builds on reaches the other admin. Should
/// `b` drop it because it does not hold that change yet, `a` offers it again once `b`
/// announces the new head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_right_after_a_log_change_reaches_the_other_admin() {
    let (a, b, c) = (
        Device::new("a", 51),
        Device::new("b", 52),
        Device::new("c", 53),
    );
    let cluster = two_admin_cluster(&a, &b, &c);
    let [node_a, node_b, node_c] = start_three(&a, &b, &c, &cluster).await;

    let head = node_a.log().await.unwrap().head_spec();
    let mut removal = head.clone();
    removal.folders[0].devices.retain(|name| name != "c");
    let ApplyOutcome::Applied(moved) = node_a.apply_or_propose(removal).await.unwrap() else {
        panic!("a removal needed more than one approval");
    };
    let next = node_a.log().await.unwrap().head_spec();
    let ApplyOutcome::Proposed(proposal, _) = node_a
        .apply_or_propose(with_folder(&next, "docs"))
        .await
        .unwrap()
    else {
        panic!("one admin's signature applied a grant");
    };
    let id = proposal.id().unwrap();
    eventually("b takes the new head", || async {
        node_b.log().await.unwrap().head() == moved.hash().unwrap()
    })
    .await;
    eventually("b holds the proposal", || async {
        open_ids(&node_b).await == vec![id]
    })
    .await;
    assert!(open_ids(&node_c).await.is_empty());

    for node in [node_a, node_b, node_c] {
        node.stop().await.unwrap();
    }
}
