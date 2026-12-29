// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device's key in the Keychain.

use std::collections::HashMap;

use apple_native_keyring_store::protected::Store;
use keyring_core::api::CredentialStoreApi;
use keyring_core::{Entry, Error};
use syncroh_phone::{KeyVault, VaultError};

pub(super) struct Vault;

/// There since the first unlock after a restart, because syncroh also syncs while the phone is
/// locked, and never in a backup or on another device.
const POLICY: &str = "after-first-unlock-this-device-only";

fn entry() -> Result<Entry, Error> {
    let policy = HashMap::from([("access-policy", POLICY)]);
    Store::new()?.build("io.github.saanuregh.syncroh", "device-key", Some(&policy))
}

/// Removes the key that an app the user deleted has left: iOS does not. Its index is gone, so the
/// new app joins as another device.
pub(super) fn forget_old_key() -> Result<(), String> {
    match entry().and_then(|entry| entry.delete_credential()) {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(error) => Err(format!("cannot remove the key of an earlier app: {error}")),
    }
}

impl KeyVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        match entry().and_then(|entry| entry.get_secret()) {
            Ok(secret) => Ok(Some(secret)),
            Err(Error::NoEntry) => Ok(None),
            Err(error) => Err(VaultError(error.to_string())),
        }
    }

    fn store(&self, secret: &[u8]) -> Result<(), VaultError> {
        entry()
            .and_then(|entry| entry.set_secret(secret))
            .map_err(|error| VaultError(error.to_string()))
    }
}
