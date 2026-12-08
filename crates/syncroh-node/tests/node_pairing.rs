// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pairing (M3 decisions 10-14): an admin invites a device by name, the new device joins with
//! the link or the 12 words, and then enrolls through the usual path. Relays and mDNS are off,
//! so the joiner reaches the inviter's temporary endpoint through the addresses in the link.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::RelayMode;
use iroh::endpoint::{Endpoint, presets::Empty};
use node_support::*;
use syncroh_node::node::ApplyOutcome;
use syncroh_node::pairing::messages::{JoinRequest, PairMessage, read_message, write_message};
use syncroh_node::pairing::{
    Invite, InviteLink, JoinOutcome, JoinRefused, JoinResult, PairingError,
};
use syncroh_node::protocol::PAIR_ALPN;
use syncroh_node::syncroh_core::invite::InviteSecret;
use syncroh_node::transport::{crypto_provider, quic_transport_config};

/// The config of a device in these tests: relays and mDNS off, `root` pinned when given.
fn config_text(device: &Device, root: Option<&Fingerprint>, folders: &[&str]) -> String {
    let mut text = format!("[device]\nname = {:?}\n", device.name);
    if let Some(root) = root {
        text += &format!("\n[cluster]\nroot = \"sha384:{root}\"\n");
    }
    text += "\n[network]\nrelays = \"none\"\nlocal_discovery = false\n";
    for id in folders {
        text += &format!(
            "\n[[folder]]\nid = {id:?}\npath = {:?}\n",
            device.folder(id).to_str().unwrap()
        );
    }
    text
}

fn write_config(device: &Device, root: Option<&Fingerprint>, folders: &[&str]) {
    std::fs::write(device.config_path(), config_text(device, root, folders)).unwrap();
}

async fn eventually<F: Future<Output = bool>>(what: &str, mut check: impl FnMut() -> F) {
    let deadline = Instant::now() + WAIT;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A cluster whose only device, `a`, is its admin and holds folder `docs`.
fn one_admin(a: &Device) -> Cluster {
    Cluster::with_admins(1, &[a.member()], &[("docs", &["a"])], &[("a", a)])
}

/// [`one_admin`], running.
async fn admin(a: &Device) -> (Cluster, Arc<Node>) {
    let cluster = one_admin(a);
    write_config(a, Some(&cluster.root_fp()), &["docs"]);
    let node = a.start(&cluster).await.unwrap();
    (cluster, Arc::new(node))
}

/// A device that is in no cluster yet, running.
async fn newcomer(device: &Device, folders: &[&str]) -> Node {
    write_config(device, None, folders);
    device.launch().await.unwrap()
}

async fn invite(node: &Arc<Node>, name: &str, folders: &[&str]) -> Invite {
    let folders: Vec<String> = folders.iter().map(|id| (*id).to_owned()).collect();
    node.create_invite(name, &folders).await.unwrap()
}

async fn join_link(node: &Node, link: &str) -> Result<JoinResult, NodeError> {
    let link = InviteLink::parse(link).unwrap();
    node.join(link.secret, Some(link.root), Some(link.addr))
        .await
}

async fn enrolled(node: &Node) -> bool {
    node.status().await.unwrap().enrolled
}

async fn stop(node: Arc<Node>) {
    Arc::into_inner(node)
        .expect("only the test holds the node")
        .stop()
        .await
        .unwrap();
}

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
    let a_endpoint: String = node_a
        .endpoint_id()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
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

    let attacker = Endpoint::builder(Empty)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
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
    let cluster = one_admin(&a);
    write_config(&a, Some(&cluster.root_fp()), &["docs"]);
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&cluster.entries()).unwrap();
    drop(store);
    let node_a = Arc::new(
        a.launch_with(|options| options.invite_lifetime = Duration::from_secs(1))
            .await
            .unwrap(),
    );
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
