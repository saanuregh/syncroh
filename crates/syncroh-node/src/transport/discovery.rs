// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The production endpoint: n0 discovery (pkarr publishing and DNS lookup), mDNS on the local
//! network, and relays from `[network]` in `syncroh.toml` (decision 8, design.md
//! Configuration). `relays = "none"` turns off relays and n0 discovery, leaving mDNS and the
//! fixed `[network.addresses]`, for closed networks and for tests of the real binary.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{
    BindError, Builder, Endpoint, InvalidSocketAddr, QuicTransportConfig, VarInt, presets,
};
use iroh::{EndpointAddr, RelayMode, RelayUrl, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;

use super::{crypto_provider, quic_transport_config};
use crate::protocol::{PAIR_ALPN, Version};

/// The mDNS service name, so syncroh devices answer only syncroh lookups rather than every
/// iroh application's.
const MDNS_SERVICE: &str = "syncroh";

/// `network.relays`: n0's public relays, a list of relay URLs, or none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relays {
    N0,
    Urls(Vec<RelayUrl>),
    /// No relays and no n0 discovery: devices are found by mDNS or `[network.addresses]`.
    Disabled,
}

/// The `[network]` settings the endpoint needs.
#[derive(Clone, Debug)]
pub struct NetworkConfig {
    /// The device's iroh routing key; its public half is the spec's `endpoint_id`.
    pub secret_key: SecretKey,
    pub relays: Relays,
    /// `network.local_discovery`: find and announce devices on the local network with mDNS.
    pub local_discovery: bool,
    /// `network.port`; 0 picks a free port.
    pub port: u16,
    /// `[network.addresses]`: fixed direct addresses of other devices.
    pub addresses: Vec<EndpointAddr>,
}

#[derive(Debug, thiserror::Error)]
pub enum BindEndpointError {
    #[error("binding port {port}")]
    Address {
        port: u16,
        #[source]
        source: InvalidSocketAddr,
    },
    #[error("binding the iroh endpoint")]
    Bind(#[source] BindError),
}

/// Binds the endpoint a device runs with: the syncroh TLS provider and QUIC limits, ALPNs
/// `syncroh/3` and `syncroh/2` ([`Version::alpns`]), n0 discovery unless relays are off, mDNS
/// when enabled, the fixed addresses, and the configured relays.
pub async fn bind_endpoint(config: NetworkConfig) -> Result<Endpoint, BindEndpointError> {
    let port = config.port;
    let mut builder =
        builder(config, Version::CURRENT.alpns())?.transport_config(quic_transport_config());
    if port != 0 {
        let address_error = |source| BindEndpointError::Address { port, source };
        builder = builder
            .bind_addr(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
            .map_err(address_error)?
            .bind_addr(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))
            .map_err(address_error)?;
    }
    builder.bind().await.map_err(BindEndpointError::Bind)
}

/// Binds an inviter's temporary endpoint (M3 decision 10): `config`'s key, relays and
/// discovery, ALPN `syncroh/pair/1` only, on a free port (`config.port` is ignored, since the
/// device's own endpoint holds it). The joiner may open no stream on it; the inviter opens the
/// one pairing stream.
pub async fn bind_pair_endpoint(config: NetworkConfig) -> Result<Endpoint, BindEndpointError> {
    let limits = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .build();
    builder(config, vec![PAIR_ALPN.to_vec()])?
        .transport_config(limits)
        .bind()
        .await
        .map_err(BindEndpointError::Bind)
}

/// The settings both endpoints share: provider, key, ALPNs, relays and discovery.
fn builder(config: NetworkConfig, alpns: Vec<Vec<u8>>) -> Result<Builder, BindEndpointError> {
    let builder = match config.relays {
        Relays::Disabled => Endpoint::builder(presets::Empty).relay_mode(RelayMode::Disabled),
        Relays::N0 => Endpoint::builder(presets::N0),
        Relays::Urls(urls) => Endpoint::builder(presets::N0).relay_mode(RelayMode::custom(urls)),
    };
    let mut builder = builder
        .crypto_provider(crypto_provider())
        .secret_key(config.secret_key)
        .alpns(alpns);
    if !config.addresses.is_empty() {
        builder = builder.address_lookup(MemoryLookup::from_endpoint_info(config.addresses));
    }
    if config.local_discovery {
        builder = builder.address_lookup(MdnsAddressLookup::builder().service_name(MDNS_SERVICE));
    }
    Ok(builder)
}
