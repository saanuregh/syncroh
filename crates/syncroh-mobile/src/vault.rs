// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device key in the phone's own key storage, handed to the engine as its OS keychain, so
//! every rule of `syncroh_node::keys` holds unchanged.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use keyring_core::api::{Credential, CredentialApi, CredentialStoreApi};
use keyring_core::{Entry, Error, Result};
use zeroize::Zeroizing;

/// Keeps this device's secret key. The app implements it: on Android with a file encrypted by
/// a Keystore key, on iOS with a Keychain item readable after the first unlock and never
/// synced or restored to another device.
///
/// There is one secret per app. Whoever has it is this device, so it must not reach a backup.
/// Both methods are called from a background thread and may block.
#[uniffi::export(with_foreign)]
pub trait KeyVault: Send + Sync {
    /// The bytes last given to `store`, or nothing if `store` was never called. Any trouble,
    /// such as a locked phone or a ciphertext that does not decrypt, must be an error: with
    /// nothing, a first start makes a new device.
    fn load(&self) -> std::result::Result<Option<Vec<u8>>, VaultError>;

    /// Keeps `secret` durably before it returns, replacing what was there.
    fn store(&self, secret: Vec<u8>) -> std::result::Result<(), VaultError>;
}

/// Why a `KeyVault` could not do its work.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VaultError {
    /// `reason` is shown to the user after "cannot read the device key".
    #[error("{reason}")]
    Unavailable { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for VaultError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> VaultError {
        VaultError::Unavailable {
            reason: error.reason,
        }
    }
}

/// A [`KeyVault`] as a credential store with a single entry.
///
/// It ignores the service and account it is asked for. The engine derives the account from the
/// path of the state directory, so that several daemons of one user keep separate entries; iOS
/// changes that path when the app is updated, and a vault keyed by it would lose the device's
/// identity then. An app has one node and so needs one entry.
pub(crate) struct VaultStore(pub(crate) Arc<dyn KeyVault>);

impl CredentialStoreApi for VaultStore {
    fn vendor(&self) -> String {
        "syncroh-mobile".to_owned()
    }

    fn id(&self) -> String {
        "the app's key vault".to_owned()
    }

    fn build(
        &self,
        _service: &str,
        _account: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> Result<Entry> {
        Ok(Entry::new_with_credential(Arc::new(VaultCredential(
            self.0.clone(),
        ))))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct VaultCredential(Arc<dyn KeyVault>);

fn failed(error: VaultError) -> Error {
    Error::PlatformFailure(Box::new(error))
}

impl CredentialApi for VaultCredential {
    // The copy belongs to UniFFI, which cannot wipe what it passes to Kotlin or Swift.
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        self.0.store(secret.to_vec()).map_err(failed)
    }

    /// The engine wipes what this returns.
    fn get_secret(&self) -> Result<Vec<u8>> {
        self.0.load().map_err(failed)?.ok_or(Error::NoEntry)
    }

    fn delete_credential(&self) -> Result<()> {
        Err(Error::NotSupportedByStore(
            "the device key is deleted with the app".to_owned(),
        ))
    }

    fn get_credential(&self) -> Result<Option<Arc<Credential>>> {
        self.get_secret().map(Zeroizing::new)?;
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        None
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
