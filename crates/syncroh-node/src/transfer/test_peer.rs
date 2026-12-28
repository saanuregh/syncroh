// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Peers for unit tests: connections on localhost whose other end the test runs by hand.

use std::sync::Arc;

use iroh::RelayMode;
use iroh::endpoint::{Connection, Endpoint, presets::Empty};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};
use tokio::sync::Semaphore;

use super::Source;
use crate::protocol::Version;
use crate::transport::{MAX_BLOCK_STREAMS, crypto_provider, quic_transport_config};

pub(super) fn peer(n: u8) -> Fingerprint {
    Fingerprint::from_bytes([n; FINGERPRINT_LEN])
}

pub(super) struct TestPeer {
    pub(super) source: Source,
    /// The peer's end.
    pub(super) conn: Connection,
    _endpoints: [Endpoint; 2],
}

impl TestPeer {
    pub(super) async fn connect(n: u8) -> TestPeer {
        let version = Version::CURRENT;
        let bind = || {
            Endpoint::builder(Empty)
                .crypto_provider(crypto_provider())
                .transport_config(quic_transport_config())
                .alpns(vec![version.alpn().to_vec()])
                .relay_mode(RelayMode::Disabled)
                .bind()
        };
        let (ours, theirs) = (bind().await.unwrap(), bind().await.unwrap());
        let accept = async { theirs.accept().await.unwrap().accept().unwrap().await };
        let (dialed, accepted) = tokio::join!(ours.connect(theirs.addr(), version.alpn()), accept);
        TestPeer {
            source: Source {
                peer: peer(n),
                link: u64::from(n),
                conn: dialed.unwrap(),
                version,
                streams: Arc::new(Semaphore::new(MAX_BLOCK_STREAMS)),
            },
            conn: accepted.unwrap(),
            _endpoints: [ours, theirs],
        }
    }
}
