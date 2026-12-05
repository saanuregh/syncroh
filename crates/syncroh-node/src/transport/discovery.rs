// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The production endpoint: n0 discovery (pkarr publishing and DNS lookup), mDNS on the local
//! network, and relays from `[network]` in `syncroh.toml` (decision 8, design.md
//! Configuration). Tests build their own endpoints without discovery or relays.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use iroh::endpoint::{BindError, Endpoint, InvalidSocketAddr, presets};
use iroh::{RelayMode, RelayUrl, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;

use super::{crypto_provider, quic_transport_config};
use crate::protocol::ALPN;

/// The mDNS service name, so syncroh devices answer only syncroh lookups rather than every
/// iroh application's.
const MDNS_SERVICE: &str = "syncroh";

/// `network.relays`: n0's public relays, or a list of relay URLs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relays {
    N0,
    Urls(Vec<RelayUrl>),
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

/// Binds the endpoint a device runs with: the syncroh TLS provider and QUIC limits, ALPN
/// `syncroh/1`, n0 discovery, mDNS when enabled, and the configured relays.
pub async fn bind_endpoint(config: NetworkConfig) -> Result<Endpoint, BindEndpointError> {
    let mut builder = Endpoint::builder(presets::N0)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .secret_key(config.secret_key)
        .alpns(vec![ALPN.to_vec()]);
    if let Relays::Urls(urls) = config.relays {
        builder = builder.relay_mode(RelayMode::custom(urls));
    }
    if config.local_discovery {
        builder = builder.address_lookup(MdnsAddressLookup::builder().service_name(MDNS_SERVICE));
    }
    if config.port != 0 {
        let port = config.port;
        let address_error = |source| BindEndpointError::Address { port, source };
        builder = builder
            .bind_addr(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
            .map_err(address_error)?
            .bind_addr(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))
            .map_err(address_error)?;
    }
    builder.bind().await.map_err(BindEndpointError::Bind)
}
