// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Device key backends (decisions 25, 37, 48).
//!
//! The device's whole identity is one 32-byte seed. Two keys derive from it through labelled
//! HKDF-SHA-384: the ML-DSA-87 device key ([`DEVICE_KEY_LABEL`]) and the iroh Ed25519 routing
//! key ([`ENDPOINT_KEY_LABEL`]), so the EndpointId is fixed and tied to the device.
//!
//! Backends:
//!
//! - [`KeyBackend::File`]: `device.key` in the state directory, created at first start.
//! - [`KeyBackend::KeyFile`]: the `device.key_file` path from `syncroh.toml`, such as a systemd
//!   credential or an agenix secret, written by `syncroh device keygen`.
//! - [`KeyBackend::Tpm`] (`device.key_backend = "tpm"`): the systemd credential `device-key`
//!   in `$CREDENTIALS_DIRECTORY`, sealed to the TPM with `systemd-creds encrypt
//!   --with-key=tpm2` and decrypted by systemd (`LoadCredentialEncrypted=`) before syncroh
//!   starts. syncroh never creates it; the NixOS module's sealing unit does.
//! - [`KeyBackend::Keychain`]: an entry in the OS keychain (see [`keychain`]), created at
//!   first start like the state directory's file.
//!
//! `key_backend = "auto"`, the default, picks `KeyFile` when `key_file` is set, else the
//! recorded backend, else at first start the state directory's file when one is there, else
//! the keychain when [`Keychain`] has one for `auto`, else the state directory's file.
//!
//! All use the same format: the line `syncroh-device-seed 1`, then the seed as 64 lowercase
//! hex digits on the next line. A key file must be a regular file (a symlink to one is fine)
//! owned by this user or root that only its owner may read or write; anything else is
//! refused, as ssh does; on Windows the owner may also be SYSTEM or Administrators, and those two
//! may have access. One exception: a systemd credential (`LoadCredential=`), which
//! systemd shows as mode 0440 (an ACL grants the service's user read access) inside
//! `$CREDENTIALS_DIRECTORY`, a directory only the service can reach; its rules are all in
//! `allow_systemd_credential`.
//!
//! The backend and the device fingerprint are recorded in the index store at first start.
//! Later starts must use the same backend kind and find the key there: a missing key is a hard
//! error, never a reason to make a new identity, and a key that does not match the recorded
//! fingerprint is refused. The key file path itself may change. Two switches are allowed. At
//! start, from `KeyFile` to `Tpm` when the sealed key has the recorded fingerprint, which is how an
//! existing key is moved into the TPM (decision 17). The switch is recorded only by
//! [`confirm_backend`] once the daemon is ready, which is also when the NixOS module deletes
//! the plain key file. Until then the record still names `KeyFile`, so a sealed start that
//! fails later leaves the admin free to turn the TPM off again and start from the intact key
//! file. From `File` to `Keychain`, only through [`store_in_keychain`] on a running node
//! (decision 16).

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use syncroh_core::crypto::{CryptoError, Fingerprint, Seed, SigningKey};

use crate::config::{DeviceConfig, KeySource};
use crate::store::{Store, StoreError};

mod key_file;
mod keychain;

#[cfg(all(test, unix))]
use key_file::read_key_file_with;
pub use key_file::{CREDENTIALS_DIRECTORY, read_key_file, read_owner_only_file, write_key_file};
use key_file::{key_file_text, parse_key_file};
pub use keychain::{
    KEYCHAIN_SERVICE, Keychain, keychain_account, read_keychain_seed, store_in_keychain,
};

pub const KEY_FILE_NAME: &str = "device.key";
/// The credential name the TPM backend reads, as given to `systemd-creds encrypt --name`.
pub const TPM_CREDENTIAL_NAME: &str = "device-key";
pub const DEVICE_KEY_LABEL: &str = "device";
pub const ENDPOINT_KEY_LABEL: &str = "iroh-endpoint";

/// Stored in the device record by variant index: new variants go last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyBackend {
    File,
    KeyFile,
    Tpm,
    Keychain,
}

impl fmt::Display for KeyBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyBackend::File => "file in the state directory",
            KeyBackend::KeyFile => "device.key_file",
            KeyBackend::Tpm => "TPM2-sealed systemd credential",
            KeyBackend::Keychain => "OS keychain",
        })
    }
}

/// Where a device key lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyLocation {
    Path(PathBuf),
    /// An OS keychain entry.
    Keychain {
        service: String,
        account: String,
    },
}

impl fmt::Display for KeyLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyLocation::Path(path) => write!(f, "{}", path.display()),
            KeyLocation::Keychain { service, account } => {
                write!(f, "the OS keychain entry {service}/{account}")
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error(
        "{path} may be read or written by others (mode {mode:o}); allow the owner only \
         (chmod 600)"
    )]
    LoosePermissions { path: PathBuf, mode: u32 },
    #[cfg(windows)]
    #[error(
        "{path} may be opened by others (account {user}); allow only yourself, for example with \
         `icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%\":F /remove:g *{user}` in cmd"
    )]
    OpenToOthers {
        path: PathBuf,
        user: crate::files::UserId,
    },
    #[error("{path} belongs to user {uid}, not to this user or {ROOT}")]
    WrongOwner {
        path: PathBuf,
        uid: crate::files::UserId,
    },
    #[error("{path} is not a regular file")]
    NotAFile { path: PathBuf },
    #[error("{path} is in $CREDENTIALS_DIRECTORY but cannot be trusted as a credential: {reason}")]
    CredentialRefused { path: PathBuf, reason: &'static str },
    #[error("{path} is not a syncroh device key file")]
    BadFormat { path: PathBuf },
    #[error(
        "the device key is missing from its recorded backend ({backend}) at {path}; restore \
         it, or move this device to a new identity on purpose"
    )]
    Missing { backend: KeyBackend, path: PathBuf },
    #[error(
        "the TPM-sealed device key is missing ({detail}); the sealing unit \
         (syncroh-keyseal.service in the NixOS module) must run before syncroh, and syncroh \
         must run under a unit with LoadCredentialEncrypted={TPM_CREDENTIAL_NAME}:<sealed \
         file>; syncroh never creates a sealed key. If the sealed file was lost, this device \
         must be re-added as a new device"
    )]
    TpmCredentialMissing { detail: String },
    #[error(
        "the index store records the device key in the {recorded}, but the config now uses \
         the {configured}; the backend is never switched silently"
    )]
    BackendChanged {
        recorded: KeyBackend,
        configured: KeyBackend,
    },
    #[error(
        "the device key is not the one this index store was created with (recorded \
         {recorded}, found {found})"
    )]
    WrongKey {
        recorded: Fingerprint,
        found: Fingerprint,
    },
    #[error("{path} already exists")]
    Exists { path: PathBuf },
    #[error("key file {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("device key")]
    Crypto(#[from] CryptoError),
    #[error("index store")]
    Store(#[from] StoreError),
    #[error("the device record in the index store is damaged")]
    BadRecord,
    #[error("the OS keychain is not available ({reason}); {why}")]
    KeychainUnavailable { why: &'static str, reason: String },
    #[error(
        "the device key is missing from its recorded backend (OS keychain), entry \
         {KEYCHAIN_SERVICE}/{account}; restore it, or move this device to a new identity on \
         purpose"
    )]
    KeychainMissing { account: String },
    #[error("the OS keychain entry {KEYCHAIN_SERVICE}/{account} is not a syncroh device key")]
    KeychainBadFormat { account: String },
    #[error(
        "the OS keychain did not return the device key just written to entry \
         {KEYCHAIN_SERVICE}/{account}"
    )]
    KeychainReadBack { account: String },
    #[error(
        "the OS keychain entry {KEYCHAIN_SERVICE}/{account} holds another device key; it is \
         never overwritten. Check what it belongs to and delete it to go on"
    )]
    KeychainEntryTaken { account: String },
    #[error("OS keychain: cannot {action}")]
    Keychain {
        action: &'static str,
        #[source]
        source: keyring_core::Error,
    },
    #[error(
        "the OS keychain account is named after the state directory {path}, which cannot be \
         resolved"
    )]
    KeychainAccount {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "the device key is in device.key_file ({path}), which syncroh never deletes; \
         store-in-keychain moves only the key in the state directory"
    )]
    KeyFileNotMoved { path: PathBuf },
    #[error("cannot store the device key in the OS keychain: {reason}")]
    NotMovable { reason: &'static str },
}

/// Who else may own a key file, for messages.
const ROOT: &str = if cfg!(windows) {
    "an administrator"
} else {
    "root"
};

/// What the store keeps about the key (decision 37).
#[derive(Serialize, Deserialize)]
struct DeviceRecord {
    backend: KeyBackend,
    /// The device key fingerprint, 48 bytes.
    device: Vec<u8>,
}

/// The device seed and the keys derived from it. Nothing here prints the seed.
pub struct DeviceKeys {
    seed: Seed,
    backend: KeyBackend,
}

impl fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

impl DeviceKeys {
    pub fn from_seed(seed: Seed, backend: KeyBackend) -> DeviceKeys {
        DeviceKeys { seed, backend }
    }

    pub fn backend(&self) -> KeyBackend {
        self.backend
    }

    /// The ML-DSA-87 device key; each call derives a new copy, since `SigningKey` cannot be
    /// cloned.
    pub fn signing_key(&self) -> Result<SigningKey, KeyError> {
        Ok(SigningKey::from_seed(&self.seed, DEVICE_KEY_LABEL)?)
    }

    pub fn fingerprint(&self) -> Result<Fingerprint, KeyError> {
        Ok(self.signing_key()?.public().fingerprint())
    }

    /// The iroh routing key; its public half is the spec's `endpoint_id`.
    pub fn endpoint_secret(&self) -> Result<SecretKey, KeyError> {
        let derived = self.seed.derive(ENDPOINT_KEY_LABEL)?;
        Ok(SecretKey::from_bytes(derived.as_bytes()))
    }

    pub fn endpoint_id(&self) -> Result<[u8; 32], KeyError> {
        Ok(*self.endpoint_secret()?.public().as_bytes())
    }
}

/// Loads the device keys for a node whose state directory is `state_dir`, checking the
/// backend recorded in `store` and recording it at first start. Blocks; the first use of the
/// platform keychain may block for its probe.
pub fn load(
    state_dir: &Path,
    device: &DeviceConfig,
    store: &Store,
    keychain: &Keychain,
) -> Result<DeviceKeys, KeyError> {
    let recorded = store.device_record::<DeviceRecord>()?;
    let credentials = std::env::var_os(CREDENTIALS_DIRECTORY).map(PathBuf::from);
    let (backend, location) = key_location_with(
        state_dir,
        device,
        recorded.map(|record| record.backend),
        keychain,
        credentials.as_deref(),
    )?;
    load_from(backend, &location, store, keychain)
}

fn load_from(
    backend: KeyBackend,
    location: &KeyLocation,
    store: &Store,
    keychain: &Keychain,
) -> Result<DeviceKeys, KeyError> {
    let recorded: Option<DeviceRecord> = store.device_record()?;
    let Some(recorded) = recorded else {
        let seed = match location {
            KeyLocation::Path(path) => match (backend, read_key_file(path)) {
                (KeyBackend::File, Err(KeyError::Io { source, .. }))
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    let seed = Seed::generate()?;
                    write_key_file(path, &seed)?;
                    seed
                }
                (KeyBackend::Tpm, result) => {
                    result.map_err(|error| missing_error(backend, path, error))?
                }
                (_, result) => result?,
            },
            KeyLocation::Keychain { account, .. } => {
                let keychain_store = keychain.required("key_backend picked it")?;
                match keychain::read_seed(keychain_store, account)? {
                    Some(seed) => seed,
                    None => {
                        let seed = Seed::generate()?;
                        keychain::write_seed(keychain_store, account, &seed)?;
                        seed
                    }
                }
            }
        };
        let keys = DeviceKeys::from_seed(seed, backend);
        store.set_device_record(&DeviceRecord {
            backend,
            device: keys.fingerprint()?.as_bytes().to_vec(),
        })?;
        return Ok(keys);
    };
    // The one allowed switch (decision 17): an existing key file moved into the TPM. It is
    // read and checked below like any key; `confirm_backend` records it.
    let sealing = recorded.backend == KeyBackend::KeyFile && backend == KeyBackend::Tpm;
    if recorded.backend != backend && !sealing {
        return Err(KeyError::BackendChanged {
            recorded: recorded.backend,
            configured: backend,
        });
    }
    let seed = match location {
        KeyLocation::Path(path) => {
            read_key_file(path).map_err(|error| missing_error(backend, path, error))?
        }
        KeyLocation::Keychain { account, .. } => {
            let keychain_store =
                keychain.required("the index store records the device key there")?;
            keychain::read_seed(keychain_store, account)?.ok_or_else(|| {
                KeyError::KeychainMissing {
                    account: account.clone(),
                }
            })?
        }
    };
    let keys = DeviceKeys::from_seed(seed, backend);
    let found = check_fingerprint(&recorded, keys.fingerprint()?)?;
    if sealing {
        tracing::info!(
            fingerprint = %found,
            "device key loaded from the {backend}; the change from the {} is recorded once \
             syncroh is ready",
            KeyBackend::KeyFile
        );
    }
    Ok(keys)
}

/// Records `backend`, which the key of `device` loaded from, once the node is ready with it:
/// only the switch from `KeyFile` to `Tpm` is recorded here, as [`load`] recorded every other
/// backend at first start. Blocks.
pub fn confirm_backend(
    store: &Store,
    backend: KeyBackend,
    device: Fingerprint,
) -> Result<(), KeyError> {
    let Some(recorded) = store.device_record::<DeviceRecord>()? else {
        return Ok(());
    };
    if recorded.backend != KeyBackend::KeyFile || backend != KeyBackend::Tpm {
        return Ok(());
    }
    check_fingerprint(&recorded, device)?;
    store.set_device_record(&DeviceRecord {
        backend,
        device: recorded.device,
    })?;
    tracing::info!(
        fingerprint = %device,
        "device key backend changed from {} to {backend}; the key is unchanged",
        KeyBackend::KeyFile
    );
    Ok(())
}

/// Refuses `found` unless it is the recorded device fingerprint.
fn check_fingerprint(recorded: &DeviceRecord, found: Fingerprint) -> Result<Fingerprint, KeyError> {
    let recorded: [u8; 48] = recorded
        .device
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::BadRecord)?;
    let recorded = Fingerprint::from_bytes(recorded);
    if found != recorded {
        return Err(KeyError::WrongKey { recorded, found });
    }
    Ok(found)
}

/// The error for a key that is not there: a hint to run the sealing unit for the TPM
/// credential, else `Missing`. Any other read error is returned as it is.
fn missing_error(backend: KeyBackend, path: &Path, error: KeyError) -> KeyError {
    let KeyError::Io { source, .. } = &error else {
        return error;
    };
    if source.kind() != io::ErrorKind::NotFound {
        return error;
    }
    match backend {
        KeyBackend::Tpm => KeyError::TpmCredentialMissing {
            detail: format!("no file at {}", path.display()),
        },
        KeyBackend::File | KeyBackend::KeyFile | KeyBackend::Keychain => KeyError::Missing {
            backend,
            path: path.to_owned(),
        },
    }
}

/// The backend and place the device key lives in: the sealed credential with
/// `key_backend = "tpm"`, the keychain with `"keychain"`, else `key_file` when set, else
/// `device.key` in the state directory, except that `"auto"` follows the `recorded` backend
/// and may pick the keychain at first start (see the module docs). Without the record (the
/// CLI, which does not open the index store) `auto` finds a key the same way as at first
/// start. Errors when the keychain is needed but not available.
pub fn key_location(
    state_dir: &Path,
    device: &DeviceConfig,
    recorded: Option<KeyBackend>,
    keychain: &Keychain,
) -> Result<(KeyBackend, KeyLocation), KeyError> {
    let credentials = std::env::var_os(CREDENTIALS_DIRECTORY).map(PathBuf::from);
    key_location_with(
        state_dir,
        device,
        recorded,
        keychain,
        credentials.as_deref(),
    )
}

fn key_location_with(
    state_dir: &Path,
    device: &DeviceConfig,
    recorded: Option<KeyBackend>,
    keychain: &Keychain,
    credentials: Option<&Path>,
) -> Result<(KeyBackend, KeyLocation), KeyError> {
    let state_file = state_dir.join(KEY_FILE_NAME);
    let in_keychain = |why| {
        keychain.required(why)?;
        Ok::<_, KeyError>((KeyBackend::Keychain, keychain::location(state_dir)?))
    };
    Ok(match (device.key_backend, &device.key_file) {
        (KeySource::Tpm, _) => {
            let dir = credentials.ok_or_else(|| KeyError::TpmCredentialMissing {
                detail: format!("{CREDENTIALS_DIRECTORY} is not set"),
            })?;
            (
                KeyBackend::Tpm,
                KeyLocation::Path(dir.join(TPM_CREDENTIAL_NAME)),
            )
        }
        (KeySource::Keychain, _) => {
            in_keychain("key_backend = \"keychain\" keeps the device key there")?
        }
        (KeySource::File | KeySource::Auto, Some(path)) => {
            (KeyBackend::KeyFile, KeyLocation::Path(path.clone()))
        }
        (KeySource::File, None) => (KeyBackend::File, KeyLocation::Path(state_file)),
        (KeySource::Auto, None) => match recorded {
            Some(KeyBackend::Keychain) => {
                in_keychain("the index store records the device key there")?
            }
            // A key recorded elsewhere is looked for where M2's default looked, so a
            // config that dropped `key_file` or `key_backend` gets the same error as before.
            Some(_) => (KeyBackend::File, KeyLocation::Path(state_file)),
            None if fs::symlink_metadata(&state_file).is_ok() => {
                (KeyBackend::File, KeyLocation::Path(state_file))
            }
            None if keychain.picked_by_auto() => in_keychain("key_backend = \"auto\" picked it")?,
            None => (KeyBackend::File, KeyLocation::Path(state_file)),
        },
    })
}

#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, windows))]
mod windows_tests;
