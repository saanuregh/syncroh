// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device's key, encrypted by the Keystore.

use nsh::jni::objects::JByteArray;
use syncroh_phone::{KeyVault, VaultError};

use super::java::java;

pub(super) struct Vault;

impl KeyVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        java(|java| {
            let secret = java.get("Vault", "load", "", "[B", &[])?;
            if secret.is_null() {
                return Ok(None);
            }
            java.env
                .convert_byte_array(JByteArray::from(secret))
                .map(Some)
        })
        .map_err(VaultError)
    }

    fn store(&self, secret: &[u8]) -> Result<(), VaultError> {
        java(|java| {
            let secret = java.env.byte_array_from_slice(secret)?;
            java.run("Vault", "store", "[B", &[(&secret).into()])
        })
        .map_err(VaultError)
    }
}
