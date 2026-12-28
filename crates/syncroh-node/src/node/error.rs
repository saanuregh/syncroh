// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`NodeError`]: what the [`super::Node`] handle's calls fail with.

use std::path::PathBuf;

use iroh::EndpointId;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::LogError;

use crate::config::ConfigError;
use crate::keys::KeyError;
use crate::pairing::PairingError;
use crate::storage::StorageError;
use crate::store::StoreError;
use crate::transport::{BindEndpointError, SessionError};

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Keys(#[from] KeyError),
    #[error("index store")]
    Store(#[from] StoreError),
    #[error("creating the state directory {path}")]
    StateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the state directory {path} belongs to user {uid}, not to this user")]
    StateDirOwner {
        path: PathBuf,
        uid: crate::files::UserId,
    },
    #[error("network.relay_token_file is not supported yet; remove it from syncroh.toml")]
    RelayTokenUnsupported,
    #[error("the endpoint's id {found} is not this device's routing key {expected}")]
    WrongEndpoint {
        expected: EndpointId,
        found: EndpointId,
    },
    #[error(transparent)]
    Bind(#[from] BindEndpointError),
    #[error("transport")]
    Transport(#[from] SessionError),
    #[error("membership log")]
    Log(#[from] LogError),
    #[error("folder {0:?} is not running")]
    NoFolder(String),
    #[error("syncing is paused on this device; continue with `syncroh unpause`")]
    Paused,
    #[error("this device is not send-only for folder {0:?}; only a send-only device overrides")]
    NotSendOnly(String),
    #[error("folder storage")]
    Storage(#[from] StorageError),
    #[error("the node has stopped")]
    Stopped,
    #[error(
        "admin {0:?} needs a root-signed certificate, which needs its full public key, and this \
         device has not met it: let that device connect to this one once, or run the \
         promotion on that device"
    )]
    AdminKeyUnknown(String),
    #[error("the root-signed entries are not acceptable: {0}")]
    BadRootEntries(&'static str),
    #[error("refusing to apply the spec: {0}")]
    SpecRefused(String),
    #[error("folder {0:?} is not stopped by an identity mismatch; there is nothing to rebind")]
    NotMismatched(String),
    #[error(
        "syncroh.toml sets cluster.id = \"sha384:{configured}\", but this device's membership \
         log belongs to cluster sha384:{log}; correct or remove cluster.id"
    )]
    ClusterIdMismatch {
        configured: Fingerprint,
        log: Fingerprint,
    },
    #[error("every member must run protocol {version} first; upgrade {}", .lagging.join(", "))]
    MembersMustUpgrade { version: u32, lagging: Vec<String> },
    #[error(
        "syncroh.toml pins no cluster.root, but this device holds a membership log; set \
         cluster.root to the cluster's root"
    )]
    NoClusterRoot,
    #[error(transparent)]
    Pairing(#[from] PairingError),
}
