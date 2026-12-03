// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Task 2 spike: post-quantum key exchange over iroh, and its cost against n0's public relays.
//!
//! Needs internet access. Prints the negotiated group for a direct and a relayed connection, and
//! the time each provider takes to connect to its home relay.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use iroh::EndpointAddr;
use iroh::endpoint::{Endpoint, presets::N0};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use syncroh_node::transport::{crypto_provider, negotiated_kx_group, require_device_kx_group};

const ALPN: &[u8] = b"syncroh-spike/pq/0";
const ROUNDS: usize = 5;
const ONLINE_TIMEOUT: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .init();

    relayed_connection().await?;

    let stock = Arc::new(aws_lc_rs::default_provider());
    let mut stock_ms = Vec::new();
    let mut pq_ms = Vec::new();
    for _ in 0..ROUNDS {
        stock_ms.push(time_to_online(stock.clone()).await?);
        pq_ms.push(time_to_online(crypto_provider()).await?);
    }
    println!("relay online, stock aws-lc provider (ms): {stock_ms:?}");
    println!("relay online, syncroh provider (ms):      {pq_ms:?}");
    println!(
        "median: stock {} ms, syncroh {} ms",
        median(&mut stock_ms),
        median(&mut pq_ms)
    );
    Ok(())
}

/// Two endpoints on n0's relays; the client dials the server by relay URL only, so the handshake
/// travels through the relay.
async fn relayed_connection() -> Result<()> {
    let server = Endpoint::builder(N0)
        .crypto_provider(crypto_provider())
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    tokio::time::timeout(ONLINE_TIMEOUT, server.online())
        .await
        .context("server did not reach a relay")?;
    let relay = server
        .addr()
        .relay_urls()
        .next()
        .cloned()
        .context("no home relay")?;

    let client = Endpoint::builder(N0)
        .crypto_provider(crypto_provider())
        .bind()
        .await?;
    tokio::time::timeout(ONLINE_TIMEOUT, client.online())
        .await
        .context("client did not reach a relay")?;

    let accept = {
        let server = server.clone();
        tokio::spawn(async move {
            anyhow::Ok(server.accept().await.context("incoming")?.accept()?.await?)
        })
    };
    let started = Instant::now();
    let client_conn = client
        .connect(
            EndpointAddr::new(server.id()).with_relay_url(relay.clone()),
            ALPN,
        )
        .await?;
    let elapsed = started.elapsed();
    let server_conn = accept.await??;

    println!("relayed via {relay}: handshake {} ms", elapsed.as_millis());
    println!(
        "relayed: client group {:?}, server group {:?}",
        negotiated_kx_group(&client_conn),
        negotiated_kx_group(&server_conn)
    );
    require_device_kx_group(&client_conn)?;
    require_device_kx_group(&server_conn)?;
    println!("relayed: device check passed on both sides");

    client_conn.close(0u32.into(), b"done");
    client.close().await;
    server.close().await;
    Ok(())
}

async fn time_to_online(provider: Arc<CryptoProvider>) -> Result<u128> {
    let started = Instant::now();
    let endpoint = Endpoint::builder(N0)
        .crypto_provider(provider)
        .bind()
        .await?;
    tokio::time::timeout(ONLINE_TIMEOUT, endpoint.online())
        .await
        .context("no relay connection within 30 s")?;
    let ms = started.elapsed().as_millis();
    endpoint.close().await;
    Ok(ms)
}

fn median(values: &mut [u128]) -> u128 {
    values.sort_unstable();
    values[values.len() / 2]
}
