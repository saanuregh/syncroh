// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pairing (M3 decisions 10-14): an admin invites a device by name, the new device joins with
//! the link or the 12 words, and then enrolls through the usual path. Relays and mDNS are off,
//! so the joiner reaches the inviter's temporary endpoint through the addresses in the link.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

mod pairing_support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use node_support::*;
use syncroh_node::node::ApplyOutcome;
use syncroh_node::pairing::messages::{JoinRequest, PairMessage, read_message, write_message};
use syncroh_node::pairing::{InviteLink, JoinOutcome, JoinRefused, JoinResult, PairingError};
use syncroh_node::protocol::PAIR_ALPN;
use syncroh_node::syncroh_core::invite::InviteSecret;
use syncroh_node::text::hex;

use pairing_support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_pairing_adds_the_device_which_enrolls_and_syncs() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (cluster, node_a) = admin(&a).await;
    let node_b = newcomer(&b, &["docs"]).await;
    assert!(!enrolled(&node_b).await);

    let invite = invite(&node_a, "b", &["docs"]).await;
    assert_eq!(invite.words.len(), 12);
    let JoinResult::Joined { root, outcome } = join_link(&node_b, &invite.link).await.unwrap()
    else {
        panic!("a link join asked for confirmation");
    };
    assert_eq!(root, cluster.root_fp());
    assert_eq!(outcome, JoinOutcome::Added);

    let spec = node_a.log().await.unwrap().head_spec();
    let entry = spec.device("b").expect("the spec lists b");
    assert_eq!(entry.fingerprint, b.fp());
    assert_eq!(entry.endpoint_id, b.endpoint_id());
    let docs = spec
        .folders
        .iter()
        .find(|folder| folder.id == "docs")
        .unwrap();
    assert!(docs.devices.contains(&"b".to_owned()), "{docs:?}");

    let config = std::fs::read_to_string(b.config_path()).unwrap();
    assert!(
        config.contains(&format!("root = \"sha384:{}\"", cluster.root_fp())),
        "{config}"
    );
    let a_endpoint = hex(node_a.endpoint_id().as_bytes());
    assert!(config.contains(&a_endpoint), "{config}");

    eventually("b enrolls", || enrolled(&node_b)).await;
    a.write("docs", "hello.txt", b"from a");
    sync(&node_a).await;
    eventually("the file reaches b", || async {
        sync(&node_b).await;
        b.read("docs", "hello.txt").as_deref() == Some(b"from a".as_slice())
    })
    .await;
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

/// The words carry only the secret: the joiner must confirm the root it is shown. The address
/// comes from the link here, since these tests run without discovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_pairing_needs_root_confirmation() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (cluster, node_a) = admin(&a).await;
    let node_b = newcomer(&b, &["docs"]).await;

    let invite = invite(&node_a, "b", &["docs"]).await;
    let words: Vec<&str> = invite.words.to_vec();
    let secret = InviteSecret::from_words(&words).unwrap();
    let addr = InviteLink::parse(&invite.link).unwrap().addr;
    let JoinResult::ConfirmRoot { root, inviter, .. } =
        node_b.join(secret, None, Some(addr)).await.unwrap()
    else {
        panic!("a words join did not ask to confirm the root");
    };
    assert_eq!(root, cluster.root_fp());
    assert_eq!(inviter, a.fp());
    let config = std::fs::read_to_string(b.config_path()).unwrap();
    assert!(
        !config.contains("root"),
        "written before confirmation: {config}"
    );

    let wrong = Fingerprint::from_bytes([9; 48]);
    assert!(matches!(
        node_b.confirm_join(wrong).await,
        Err(NodeError::Pairing(PairingError::RootNotConfirmed))
    ));
    let JoinResult::Joined { outcome, .. } = node_b.confirm_join(root).await.unwrap() else {
        panic!("confirming did not join");
    };
    assert_eq!(outcome, JoinOutcome::Added);
    assert!(matches!(
        node_b.confirm_join(root).await,
        Err(NodeError::Pairing(PairingError::NothingToConfirm))
    ));
    eventually("b enrolls", || enrolled(&node_b)).await;
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

/// A client that reaches the temporary endpoint without the secret: its proof is refused, the
/// next attempt waits out the one-second limit, and the invite still works afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_secret_is_refused_and_the_invite_still_works() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (_cluster, node_a) = admin(&a).await;
    let node_b = newcomer(&b, &["docs"]).await;
    let invite = invite(&node_a, "b", &["docs"]).await;
    let addr = InviteLink::parse(&invite.link).unwrap().addr;

    let attacker = bare_endpoint().await;
    let key = SigningKey::from_seed(&Seed::from_bytes(&[66; 32]), "device").unwrap();
    let mut answered = Vec::new();
    for _ in 0..2 {
        let conn = attacker.connect(addr.clone(), PAIR_ALPN).await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let Some(PairMessage::Offer(_)) = read_message(&mut recv).await.unwrap() else {
            panic!("the inviter did not offer first");
        };
        let request = JoinRequest {
            joiner_public: key.public(),
            joiner_endpoint: *attacker.id().as_bytes(),
            mac: vec![0; 48],
            signature: key.sign("pair", &[0; 48]).unwrap(),
        };
        write_message(&mut send, &PairMessage::Request(request))
            .await
            .unwrap();
        let answer = read_message(&mut recv).await.unwrap();
        assert!(
            matches!(answer, Some(PairMessage::Refused(JoinRefused::BadProof))),
            "{answer:?}"
        );
        answered.push(Instant::now());
        conn.close(0u32.into(), b"");
    }
    assert!(
        answered[1] - answered[0] >= Duration::from_millis(900),
        "the second bad proof was answered after {:?}",
        answered[1] - answered[0]
    );
    attacker.close().await;

    let joined = join_link(&node_b, &invite.link).await.unwrap();
    assert!(matches!(joined, JoinResult::Joined { .. }), "{joined:?}");
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_invite_is_refused() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let node_a = admin_with_lifetime(&a, Duration::from_secs(1)).await;
    let node_b = newcomer(&b, &["docs"]).await;

    let invite = invite(&node_a, "b", &["docs"]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let refused = join_link(&node_b, &invite.link).await;
    assert!(refused.is_err(), "{refused:?}");
    assert!(
        node_a
            .log()
            .await
            .unwrap()
            .head_spec()
            .device("b")
            .is_none()
    );
    let config = std::fs::read_to_string(b.config_path()).unwrap();
    assert!(!config.contains("root"), "{config}");
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_is_used_once() {
    let (a, b, c) = (
        Device::new("a", 11),
        Device::new("b", 12),
        Device::new("c", 13),
    );
    let (_cluster, node_a) = admin(&a).await;
    let (node_b, node_c) = (newcomer(&b, &[]).await, newcomer(&c, &[]).await);
    let invite = invite(&node_a, "b", &[]).await;
    join_link(&node_b, &invite.link).await.unwrap();
    let refused = join_link(&node_c, &invite.link).await;
    assert!(refused.is_err(), "{refused:?}");
    let spec = node_a.log().await.unwrap().head_spec();
    assert_eq!(spec.device("b").unwrap().fingerprint, b.fp());
    assert!(
        spec.devices
            .iter()
            .all(|device| device.fingerprint != c.fp())
    );
    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
    stop(node_a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_most_four_invites_are_open() {
    let a = Device::new("a", 11);
    let (_cluster, node_a) = admin(&a).await;
    for name in ["b1", "b2", "b3", "b4"] {
        invite(&node_a, name, &[]).await;
    }
    let refused = node_a.create_invite("b5", &[]).await;
    assert!(
        matches!(
            refused,
            Err(NodeError::Pairing(PairingError::TooManyInvites))
        ),
        "{refused:?}"
    );
    stop(node_a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_are_checked_before_they_open() {
    let (a, m) = (Device::new("a", 11), Device::new("m", 12));
    let members = [a.member(), m.member()];
    let cluster = Cluster::with_admins(1, &members, &[("docs", &["a"])], &[("a", &a)]);
    for device in [&a, &m] {
        write_config(device, Some(&cluster.root_fp()), &["docs"]);
    }
    let node_a = Arc::new(a.start(&cluster).await.unwrap());
    let node_m = Arc::new(m.start(&cluster).await.unwrap());

    let refused = node_m.create_invite("b", &[]).await.unwrap_err();
    assert!(
        matches!(refused, NodeError::Pairing(PairingError::NotAdmin)),
        "{refused:?}"
    );
    assert!(
        refused
            .to_string()
            .contains("invites need an admin device; ask an admin to run syncroh device invite"),
        "{refused}"
    );
    let taken = node_a.create_invite("m", &[]).await.unwrap_err();
    assert!(
        matches!(taken, NodeError::Pairing(PairingError::NameTaken(_))),
        "{taken:?}"
    );
    let folder = ["nope".to_owned()];
    let missing = node_a.create_invite("b", &folder).await.unwrap_err();
    assert!(
        matches!(missing, NodeError::Pairing(PairingError::NoFolder(_))),
        "{missing:?}"
    );
    let bad_name = node_a.create_invite("bad\"name", &[]).await.unwrap_err();
    assert!(
        matches!(bad_name, NodeError::Pairing(PairingError::Spec(_))),
        "{bad_name:?}"
    );
    stop(node_m).await;
    stop(node_a).await;
}

/// With `approvals = 2` the invite opens a proposal; the joiner waits unenrolled until the
/// second admin approves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approvals_two_proposes_and_the_joiner_enrolls_after_approval() {
    let (a, c, b) = (
        Device::new("a", 11),
        Device::new("c", 13),
        Device::new("b", 12),
    );
    let members = [a.member(), c.member()];
    let mut cluster = Cluster::with_admins(
        1,
        &members,
        &[("docs", &["a", "c"])],
        &[("a", &a), ("c", &c)],
    );
    let mut next = cluster.log.head_spec();
    next.approvals = 2;
    cluster.log.apply(next, &cluster.root).unwrap();
    for device in [&a, &c] {
        write_config(device, Some(&cluster.root_fp()), &["docs"]);
    }
    let node_a = Arc::new(a.start(&cluster).await.unwrap());
    let node_c = a_peer(&c, &cluster, &a, &node_a).await;
    let node_b = newcomer(&b, &["docs"]).await;

    let invite = invite(&node_a, "b", &["docs"]).await;
    let JoinResult::Joined {
        outcome: JoinOutcome::Proposed { id },
        ..
    } = join_link(&node_b, &invite.link).await.unwrap()
    else {
        panic!("one admin's signature added a device");
    };
    assert!(
        node_a
            .log()
            .await
            .unwrap()
            .head_spec()
            .device("b")
            .is_none()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!enrolled(&node_b).await, "enrolled before the approval");

    eventually("c holds the proposal", || async {
        let proposals = node_c.proposals().await.unwrap();
        proposals.iter().any(|(p, _)| p.id().unwrap() == id)
    })
    .await;
    let approved = node_c.approve(id).await.unwrap();
    assert!(matches!(approved, ApplyOutcome::Applied(_)), "{approved:?}");
    eventually("b enrolls", || enrolled(&node_b)).await;
    node_b.stop().await.unwrap();
    node_c.stop().await.unwrap();
    stop(node_a).await;
}

/// Starts `device` and connects it with `peer`.
async fn a_peer(device: &Device, cluster: &Cluster, peer: &Device, node_peer: &Node) -> Node {
    let node = device.start(cluster).await.unwrap();
    introduce(device, &node, peer, node_peer);
    sync(&node).await;
    eventually("the peers are connected", || async {
        !node.status().await.unwrap().peers.is_empty()
    })
    .await;
    node
}

/// The root in the link must be the one the inviter offers; refusing it leaves the invite open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_root_mismatch_is_refused() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (_cluster, node_a) = admin(&a).await;
    let node_b = newcomer(&b, &["docs"]).await;
    let invite = invite(&node_a, "b", &["docs"]).await;
    let link = InviteLink::parse(&invite.link).unwrap();
    let wrong = Fingerprint::from_bytes([9; 48]);
    let secret = InviteSecret::from_bytes(link.secret.as_bytes());
    let refused = node_b.join(secret, Some(wrong), Some(link.addr)).await;
    assert!(
        matches!(
            refused,
            Err(NodeError::Pairing(PairingError::RootMismatch { .. }))
        ),
        "{refused:?}"
    );
    assert!(
        node_a
            .log()
            .await
            .unwrap()
            .head_spec()
            .device("b")
            .is_none()
    );

    let joined = join_link(&node_b, &invite.link).await.unwrap();
    assert!(matches!(joined, JoinResult::Joined { .. }), "{joined:?}");
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_in_a_cluster_does_not_join() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (_cluster, node_a) = admin(&a).await;
    let node_b = newcomer(&b, &[]).await;
    let first = invite(&node_a, "b", &[]).await;
    join_link(&node_b, &first.link).await.unwrap();
    let second = invite(&node_a, "b2", &[]).await;
    let refused = join_link(&node_b, &second.link).await;
    assert!(
        matches!(
            refused,
            Err(NodeError::Pairing(PairingError::AlreadyInCluster))
        ),
        "{refused:?}"
    );
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

/// A connection that never sends its request is closed 5 s after the offer, and when every
/// slot is taken the oldest such connection makes room, so idle connections cannot block an
/// invite.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_do_not_block_an_invite() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (_cluster, node_a) = admin(&a).await;
    let node_b = newcomer(&b, &["docs"]).await;
    let invite = invite(&node_a, "b", &["docs"]).await;
    let addr = InviteLink::parse(&invite.link).unwrap().addr;
    let idle = bare_endpoint().await;

    let (conn, _send, _recv) = idle_connection(&idle, &addr).await;
    let offered = Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
    assert!(closed.is_ok(), "an idle connection stayed open");
    assert!(
        offered.elapsed() >= Duration::from_secs(4),
        "{:?}",
        offered.elapsed()
    );

    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(idle_connection(&idle, &addr).await);
    }
    let joined = tokio::time::timeout(Duration::from_secs(4), join_link(&node_b, &invite.link));
    let joined = joined.await;
    assert!(
        matches!(joined, Ok(Ok(JoinResult::Joined { .. }))),
        "{joined:?}"
    );
    drop(held);
    idle.close().await;
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

/// Once the inviter accepts a joiner's proof, the joiner gets its reply although the invite
/// expires and another connection ends while the reply is on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proven_joiner_gets_its_reply_whatever_ends_meanwhile() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let node_a = admin_with_lifetime(&a, Duration::from_secs(3)).await;
    node_a.delay_pairing_replies(Duration::from_secs(4));
    let node_b = Arc::new(newcomer(&b, &["docs"]).await);
    let invite = invite(&node_a, "b", &["docs"]).await;
    let addr = InviteLink::parse(&invite.link).unwrap().addr;
    let other = bare_endpoint().await;
    let (conn, _send, _recv) = idle_connection(&other, &addr).await;

    let (joiner, link) = (node_b.clone(), invite.link.clone());
    let join = tokio::spawn(async move { join_link(&joiner, &link).await });
    eventually("a adds b to the spec", || {
        let node_a = node_a.clone();
        async move {
            node_a
                .log()
                .await
                .unwrap()
                .head_spec()
                .device("b")
                .is_some()
        }
    })
    .await;
    conn.close(0u32.into(), b"");
    let joined = join.await.unwrap();
    assert!(
        matches!(joined, Ok(JoinResult::Joined { .. })),
        "{joined:?}"
    );
    other.close().await;
    stop(node_b).await;
    stop(node_a).await;
}

/// A join writes the inviter's addresses to the config in the order the file keeps them, and
/// the running node takes in exactly that, so a reload finds nothing that needs a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_after_a_join_needs_no_restart() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let (_cluster, node_a) = admin(&a).await;
    // Listed after the inviter in the file, which orders entries by EndpointId.
    let later = (13..)
        .map(|seed| Device::new("c", seed))
        .find(|device| device.endpoint_id() > a.endpoint_id())
        .unwrap();
    let config = config_text(&b, None, &[])
        + &format!(
            "\n[network.addresses]\n{:?} = [\"127.0.0.1:9\"]\n",
            hex(&later.endpoint_id())
        );
    std::fs::write(b.config_path(), config).unwrap();
    let node_b = b.launch().await.unwrap();
    let invite = invite(&node_a, "b", &[]).await;
    join_link(&node_b, &invite.link).await.unwrap();
    let reloaded = node_b.reload().await.unwrap();
    assert!(reloaded.needs_restart.is_empty(), "{reloaded:?}");
    node_b.stop().await.unwrap();
    stop(node_a).await;
}

/// After `root rotate`, an inviter still pinned to the old root creates invites with the
/// rotated root and the cluster ID, so the new device pins the current root and enrolls
/// without a stale-root warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invite_after_root_rotation_uses_new_root_without_restart() {
    let (a, b, c) = (
        Device::new("a", 11),
        Device::new("b", 12),
        Device::new("c", 13),
    );
    let (cluster, node_a) = admin(&a).await;
    let old_root = cluster.root_fp();

    let plan = node_a.rotation_plan().await.unwrap();
    let new_root_key = SigningKey::from_seed(&Seed::from_bytes(&[88; 32]), "root").unwrap();
    let new_root = new_root_key.public().fingerprint();
    let mut rotation = Entry::new(
        plan.head,
        EntryBody::RootRotate {
            new_root: new_root_key.public(),
        },
    );
    rotation.sign(&cluster.root).unwrap();
    rotation.sign(&new_root_key).unwrap();
    node_a.apply_rotation(rotation).await.unwrap();
    assert_eq!(node_a.pinned_root(), old_root);

    // Link join: carries and pins the new root, keeps the genesis root as cluster ID.
    let node_b = newcomer(&b, &["docs"]).await;
    let invite_b = invite(&node_a, "b", &["docs"]).await;
    assert_eq!(invite_b.root, new_root);
    let parsed = InviteLink::parse(&invite_b.link).unwrap();
    assert_eq!(
        parsed.root, new_root,
        "invite link must carry the rotated root"
    );
    let JoinResult::Joined { root, outcome } = join_link(&node_b, &invite_b.link).await.unwrap()
    else {
        panic!("a link join asked for confirmation");
    };
    assert_eq!(root, new_root);
    assert_eq!(outcome, JoinOutcome::Added);
    let config = std::fs::read_to_string(b.config_path()).unwrap();
    assert!(
        config.contains(&format!("root = \"sha384:{new_root}\"")),
        "{config}"
    );
    assert!(
        config.contains(&format!("id = \"sha384:{old_root}\"")),
        "{config}"
    );
    eventually("b enrolls from the rotated root", || enrolled(&node_b)).await;
    assert_eq!(node_b.pinned_root(), new_root);

    // Words join: PairOffer offers the rotated root and the genesis cluster ID.
    let node_c = newcomer(&c, &["docs"]).await;
    let invite_c = invite(&node_a, "c", &["docs"]).await;
    let secret = InviteSecret::from_words(&invite_c.words).unwrap();
    let addr = InviteLink::parse(&invite_c.link).unwrap().addr;
    let JoinResult::ConfirmRoot {
        root, cluster_id, ..
    } = node_c.join(secret, None, Some(addr)).await.unwrap()
    else {
        panic!("a words join did not ask to confirm the root");
    };
    assert_eq!(root, new_root);
    assert_eq!(cluster_id, old_root);
    node_c.confirm_join(new_root).await.unwrap();
    eventually("c enrolls from the rotated root", || enrolled(&node_c)).await;

    node_c.stop().await.unwrap();
    node_b.stop().await.unwrap();
    stop(node_a).await;
}
