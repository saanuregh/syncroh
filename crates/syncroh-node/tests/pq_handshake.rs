// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::sync::Arc;

use iroh::RelayMode;
use iroh::endpoint::{Connection, Endpoint, presets::Empty};
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use syncroh_node::transport::{
    DEVICE_KX_GROUP, crypto_provider, negotiated_kx_group, require_device_kx_group,
};

const ALPN: &[u8] = b"syncroh-test/pq/0";

async fn endpoint(provider: Arc<CryptoProvider>) -> Endpoint {
    Endpoint::builder(Empty)
        .crypto_provider(provider)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .expect("bind")
}

/// Connects `client` to `server` and returns (client side, server side).
async fn connect(client: &Endpoint, server: &Endpoint) -> (Connection, Connection) {
    let accept = {
        let server = server.clone();
        tokio::spawn(async move {
            server
                .accept()
                .await
                .expect("incoming")
                .accept()
                .expect("accepting")
                .await
                .expect("server handshake")
        })
    };
    let client_conn = client
        .connect(server.addr(), ALPN)
        .await
        .expect("client handshake");
    (client_conn, accept.await.expect("accept task"))
}

#[tokio::test]
async fn pq_handshake_negotiates_mlkem1024() {
    let server = endpoint(crypto_provider()).await;
    let client = endpoint(crypto_provider()).await;
    let (client_conn, server_conn) = connect(&client, &server).await;

    assert_eq!(negotiated_kx_group(&client_conn), Some(DEVICE_KX_GROUP));
    assert_eq!(negotiated_kx_group(&server_conn), Some(DEVICE_KX_GROUP));
    require_device_kx_group(&client_conn).expect("client side is post-quantum");
    require_device_kx_group(&server_conn).expect("server side is post-quantum");
}

#[tokio::test]
async fn pq_handshake_rejects_classical_peer() {
    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];

    let server = endpoint(crypto_provider()).await;
    let client = endpoint(Arc::new(classical)).await;
    let (client_conn, server_conn) = connect(&client, &server).await;

    assert_eq!(negotiated_kx_group(&server_conn), Some(NamedGroup::X25519));
    assert!(require_device_kx_group(&server_conn).is_err());
    assert!(require_device_kx_group(&client_conn).is_err());
}
