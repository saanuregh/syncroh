// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A member run by hand over a raw endpoint, speaking one protocol version, so a test can see
//! and send each frame.

use iroh::endpoint::{RecvStream, SendStream};

use super::*;

/// An endpoint offering and accepting only `version`'s ALPN.
pub async fn endpoint_speaking(secret: &SecretKey, version: Version) -> Endpoint {
    Endpoint::builder(Empty)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .secret_key(secret.clone())
        .alpns(vec![version.alpn().to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap()
}

/// `me` dials `to` over `version` and runs a member's setup by hand: hello, then log heads
/// and an empty request.
pub async fn dial_raw(
    endpoint: &Endpoint,
    me: &Device,
    to: &Device,
    addr: iroh::EndpointAddr,
    cluster: &Cluster,
    version: Version,
) -> Connection {
    dial_raw_sending(endpoint, me, to, addr, cluster, version, Vec::new()).await
}

/// [`dial_raw`], then sends `after` on the control stream, such as pushed batches.
pub async fn dial_raw_sending(
    endpoint: &Endpoint,
    me: &Device,
    to: &Device,
    addr: iroh::EndpointAddr,
    cluster: &Cluster,
    version: Version,
    after: Vec<Message>,
) -> Connection {
    let conn = endpoint.connect(addr, version.alpn()).await.unwrap();
    let transcript = transcript(&conn, me, to, cluster, version);
    let hello = sign_hello(&me.key, &transcript, Role::Dialer, version).unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &Message::Hello(hello))
        .await
        .unwrap();
    let Some(Message::Hello(theirs)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected a hello");
    };
    verify_hello(&theirs, &transcript, Role::Acceptor, version).unwrap();
    exchange_logs(send, recv, cluster, after).await;
    conn
}

/// `me` accepts `from`'s connection, which must run `version`, and runs a member's setup by
/// hand.
pub async fn accept_raw(
    endpoint: &Endpoint,
    me: &Device,
    from: &Device,
    cluster: &Cluster,
    version: Version,
) -> Connection {
    let conn = endpoint
        .accept()
        .await
        .unwrap()
        .accept()
        .unwrap()
        .await
        .unwrap();
    assert_eq!(conn.alpn(), version.alpn());
    let transcript = transcript(&conn, from, me, cluster, version);
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    let Some(Message::Hello(theirs)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected a hello");
    };
    verify_hello(&theirs, &transcript, Role::Dialer, version).unwrap();
    let hello = sign_hello(&me.key, &transcript, Role::Acceptor, version).unwrap();
    write_frame(&mut send, &Message::Hello(hello))
        .await
        .unwrap();
    exchange_logs(send, recv, cluster, Vec::new()).await;
    conn
}

fn transcript(
    conn: &Connection,
    dialer: &Device,
    acceptor: &Device,
    cluster: &Cluster,
    version: Version,
) -> Transcript {
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, version.alpn(), b"")
        .unwrap();
    let party = |device: &Device| Party {
        endpoint_id: device.endpoint_id(),
        device: device.fp(),
    };
    Transcript {
        exporter,
        dialer: party(dialer),
        acceptor: party(acceptor),
        cluster_id: cluster.root_fp(),
    }
}

/// Both sides hold the same log: heads, an empty request each, then `after` is sent and the
/// control stream is only drained.
async fn exchange_logs(
    mut send: SendStream,
    mut recv: RecvStream,
    cluster: &Cluster,
    after: Vec<Message>,
) {
    let heads = cluster.log.heads();
    write_frame(&mut send, &Message::LogHeads { heads })
        .await
        .unwrap();
    write_frame(&mut send, &Message::LogRequest { have: None })
        .await
        .unwrap();
    assert!(matches!(
        read_frame(&mut recv).await.unwrap(),
        Some(Message::LogHeads { .. })
    ));
    assert!(matches!(
        read_frame(&mut recv).await.unwrap(),
        Some(Message::LogRequest { have: None })
    ));
    for message in &after {
        write_frame(&mut send, message).await.unwrap();
    }
    tokio::spawn(async move {
        let _send = send;
        while let Ok(Some(_)) = read_frame(&mut recv).await {}
    });
}

/// Sends `request` on a new stream of `conn` and returns every frame of the answer.
pub async fn ask(conn: &Connection, request: &Message) -> Vec<Message> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, request).await.unwrap();
    send.finish().unwrap();
    let mut answer = Vec::new();
    while let Some(frame) = read_frame(&mut recv).await.unwrap() {
        answer.push(frame);
    }
    answer
}
