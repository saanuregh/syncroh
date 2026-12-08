// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures for the pairing tests: configs with relays and mDNS off, an admin and a newcomer
//! node, bare QUIC endpoints for probing the inviter, and short ways to invite and join.

#![allow(dead_code)]

use crate::node_support::*;
use iroh::EndpointAddr;
use iroh::RelayMode;
use iroh::endpoint::{Connection, Endpoint, RecvStream, SendStream, presets::Empty};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use syncroh_node::pairing::messages::{PairMessage, read_message};
use syncroh_node::pairing::{Invite, InviteLink, JoinResult};
use syncroh_node::protocol::PAIR_ALPN;
use syncroh_node::transport::{crypto_provider, quic_transport_config};

/// The config of a device in these tests: relays and mDNS off, `root` pinned when given.
pub fn config_text(device: &Device, root: Option<&Fingerprint>, folders: &[&str]) -> String {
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

pub fn write_config(device: &Device, root: Option<&Fingerprint>, folders: &[&str]) {
    std::fs::write(device.config_path(), config_text(device, root, folders)).unwrap();
}

pub async fn eventually<F: Future<Output = bool>>(what: &str, mut check: impl FnMut() -> F) {
    let deadline = Instant::now() + WAIT;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A cluster whose only device, `a`, is its admin and holds folder `docs`.
pub fn one_admin(a: &Device) -> Cluster {
    Cluster::with_admins(1, &[a.member()], &[("docs", &["a"])], &[("a", a)])
}

/// [`one_admin`], running.
pub async fn admin(a: &Device) -> (Cluster, Arc<Node>) {
    let cluster = one_admin(a);
    write_config(a, Some(&cluster.root_fp()), &["docs"]);
    let node = a.start(&cluster).await.unwrap();
    (cluster, Arc::new(node))
}

/// A device that is in no cluster yet, running.
pub async fn newcomer(device: &Device, folders: &[&str]) -> Node {
    write_config(device, None, folders);
    device.launch().await.unwrap()
}

/// [`admin`] whose invites stay open for `lifetime`.
pub async fn admin_with_lifetime(a: &Device, lifetime: Duration) -> Arc<Node> {
    let cluster = one_admin(a);
    write_config(a, Some(&cluster.root_fp()), &["docs"]);
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&cluster.entries()).unwrap();
    drop(store);
    let node = a.launch_with(|options| options.invite_lifetime = lifetime);
    Arc::new(node.await.unwrap())
}

/// An endpoint that is no device, for talking to an invite's endpoint by hand.
pub async fn bare_endpoint() -> Endpoint {
    Endpoint::builder(Empty)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap()
}

/// Opens a pairing connection to `addr` and reads the inviter's offer, then sends nothing.
pub async fn idle_connection(
    endpoint: &Endpoint,
    addr: &EndpointAddr,
) -> (Connection, SendStream, RecvStream) {
    let conn = endpoint.connect(addr.clone(), PAIR_ALPN).await.unwrap();
    let (send, mut recv) = conn.accept_bi().await.unwrap();
    let offer = read_message(&mut recv).await.unwrap();
    assert!(matches!(offer, Some(PairMessage::Offer(_))), "{offer:?}");
    (conn, send, recv)
}

pub async fn invite(node: &Arc<Node>, name: &str, folders: &[&str]) -> Invite {
    let folders: Vec<String> = folders.iter().map(|id| (*id).to_owned()).collect();
    node.create_invite(name, &folders).await.unwrap()
}

pub async fn join_link(node: &Node, link: &str) -> Result<JoinResult, NodeError> {
    let link = InviteLink::parse(link).unwrap();
    node.join(link.secret, Some(link.root), Some(link.addr))
        .await
}

pub async fn enrolled(node: &Node) -> bool {
    node.status().await.unwrap().enrolled
}

pub async fn stop(node: Arc<Node>) {
    Arc::into_inner(node)
        .expect("only the test holds the node")
        .stop()
        .await
        .unwrap();
}
