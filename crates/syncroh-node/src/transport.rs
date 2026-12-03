// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! iroh transport: the post-quantum TLS provider and the per-connection key-exchange check.

use std::sync::Arc;

use iroh::endpoint::Connection;
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// The only key-exchange group accepted between syncroh devices (decision 9).
pub const DEVICE_KX_GROUP: NamedGroup = NamedGroup::MLKEM1024;

/// TLS provider shared by device connections, relays and discovery.
///
/// ML-KEM-1024 comes first so devices negotiate it; the classical groups stay so that
/// n0's relays and discovery servers, which lack post-quantum support, remain reachable.
/// Device connections are held to [`DEVICE_KX_GROUP`] by [`require_device_kx_group`].
/// AES-128-GCM stays because QUIC Initial packets always use it (decision 31); AES-256-GCM
/// is listed first so peers running this provider choose it for traffic.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

/// The key-exchange group a completed connection negotiated.
pub fn negotiated_kx_group(conn: &Connection) -> Option<NamedGroup> {
    conn.handshake_data()?
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

#[derive(Debug, thiserror::Error)]
#[error("peer negotiated key exchange {found:?}, syncroh devices require {DEVICE_KX_GROUP:?}")]
pub struct KxGroupError {
    pub found: Option<NamedGroup>,
}

/// Fails unless the connection negotiated [`DEVICE_KX_GROUP`].
pub fn require_device_kx_group(conn: &Connection) -> Result<(), KxGroupError> {
    match negotiated_kx_group(conn) {
        Some(DEVICE_KX_GROUP) => Ok(()),
        found => Err(KxGroupError { found }),
    }
}
