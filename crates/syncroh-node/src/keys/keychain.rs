// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The OS keychain backend: the key file's text kept as a generic secret under the service
//! [`KEYCHAIN_SERVICE`] and an account named after the state directory, so devices with
//! different state directories under one user do not share an entry. All access goes through
//! keyring-core's store abstraction: the daemon and the CLI open the platform store
//! ([`Keychain::platform`]) on first use, and tests hand in keyring-core's mock store.

use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use keyring_core::{CredentialStore, Entry};
use syncroh_core::crypto::{Fingerprint, Seed};
use zeroize::Zeroizing;

use super::{
    DeviceKeys, DeviceRecord, KEY_FILE_NAME, KeyBackend, KeyError, KeyLocation, check_fingerprint,
    key_file_text, parse_key_file, read_key_file,
};
use crate::config::{DeviceConfig, KeySource};
use crate::store::Store;

/// The service name of the keychain entry.
pub const KEYCHAIN_SERVICE: &str = "syncroh";
const ACCOUNT_PREFIX: &str = "device-seed-";

type Opened = Result<Arc<CredentialStore>, String>;

/// How syncroh reaches the OS keychain: the platform store, opened on first use, or a store
/// given by the caller. Opening never fails; an unavailable keychain is remembered with the
/// reason, which `key_backend = "auto"` takes as "use the state directory" and every other use
/// reports.
pub struct Keychain {
    open: fn() -> Opened,
    opened: OnceLock<Opened>,
    /// Whether `key_backend = "auto"` may put a new key in this keychain.
    auto: bool,
}

impl Keychain {
    /// The platform's keychain: the macOS login keychain; on Linux the Secret Service on the
    /// session D-Bus named by `DBUS_SESSION_BUS_ADDRESS` when its default collection is
    /// unlocked and it answers within 2 s; on Windows the Credential Manager, with entries that
    /// stay on this computer.
    pub fn platform() -> Keychain {
        Keychain {
            open: platform::open,
            opened: OnceLock::new(),
            auto: platform::AUTO,
        }
    }

    /// No keychain, for embedders and tests: `auto` uses the state directory.
    pub fn none() -> Keychain {
        Keychain::opened(Err(
            "this node was started without OS keychain access".to_owned()
        ))
    }

    /// The keychain in `store`, such as keyring-core's mock store in tests.
    pub fn with_store(store: Arc<CredentialStore>) -> Keychain {
        Keychain::opened(Ok(store))
    }

    fn opened(opened: Opened) -> Keychain {
        Keychain {
            open: || Err("the keychain was opened when it was made".to_owned()),
            opened: OnceLock::from(opened),
            auto: true,
        }
    }

    /// The store, or why there is none. The first call opens the platform store and may block
    /// for the Linux probe's timeout.
    pub fn store(&self) -> Result<&Arc<CredentialStore>, &str> {
        self.opened
            .get_or_init(self.open)
            .as_ref()
            .map_err(String::as_str)
    }

    /// Whether `key_backend = "auto"` puts a new device key here.
    pub(super) fn picked_by_auto(&self) -> bool {
        self.auto && self.store().is_ok()
    }

    /// The store for a use that cannot do without it; `why` says why it is needed.
    pub(super) fn required(&self, why: &'static str) -> Result<&Arc<CredentialStore>, KeyError> {
        self.store()
            .map_err(|reason| KeyError::KeychainUnavailable {
                why,
                reason: reason.to_owned(),
            })
    }
}

/// The keychain account of the node whose state directory is `state_dir`: `device-seed-` and
/// the first 16 hex digits of the SHA-256 of the canonical path.
pub fn keychain_account(state_dir: &Path) -> Result<String, KeyError> {
    let canonical = fs::canonicalize(state_dir).map_err(|source| KeyError::KeychainAccount {
        path: state_dir.to_owned(),
        source,
    })?;
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        canonical.as_os_str().as_encoded_bytes(),
    );
    Ok(format!(
        "{ACCOUNT_PREFIX}{}",
        crate::text::hex(&digest.as_ref()[..8])
    ))
}

pub(super) fn location(state_dir: &Path) -> Result<KeyLocation, KeyError> {
    Ok(KeyLocation::Keychain {
        service: KEYCHAIN_SERVICE.to_owned(),
        account: keychain_account(state_dir)?,
    })
}

fn entry(store: &Arc<CredentialStore>, account: &str) -> Result<Entry, KeyError> {
    Entry::new_in_store(store, KEYCHAIN_SERVICE, account)
        .map_err(|error| keychain_error("open the entry", error))
}

/// The seed in the entry, or `None` when there is no entry.
pub(super) fn read_seed(
    store: &Arc<CredentialStore>,
    account: &str,
) -> Result<Option<Seed>, KeyError> {
    let secret = match entry(store, account)?.get_secret() {
        Ok(secret) => Zeroizing::new(secret),
        Err(keyring_core::Error::NoEntry) => return Ok(None),
        Err(error) => return Err(keychain_error("read the device key", error)),
    };
    parse_key_file(&secret)
        .map(Some)
        .ok_or_else(|| KeyError::KeychainBadFormat {
            account: account.to_owned(),
        })
}

/// The seed in the keychain entry `account`, or `None` when there is no entry; for the CLI,
/// which reads the key without the daemon. Blocks.
pub fn read_keychain_seed(keychain: &Keychain, account: &str) -> Result<Option<Seed>, KeyError> {
    read_seed(keychain.required("the device key is there")?, account)
}

/// Writes `seed` to the entry and reads it back.
pub(super) fn write_seed(
    store: &Arc<CredentialStore>,
    account: &str,
    seed: &Seed,
) -> Result<(), KeyError> {
    entry(store, account)?
        .set_secret(key_file_text(seed).as_bytes())
        .map_err(|error| keychain_error("write the device key", error))?;
    match read_seed(store, account)? {
        Some(read) if read.as_bytes() == seed.as_bytes() => Ok(()),
        _ => Err(KeyError::KeychainReadBack {
            account: account.to_owned(),
        }),
    }
}

/// Keeps keyring-core's error as the source, without the secret bytes two of its variants
/// carry.
fn keychain_error(action: &'static str, error: keyring_core::Error) -> KeyError {
    let source = match error {
        keyring_core::Error::BadEncoding(bytes) => {
            drop(Zeroizing::new(bytes));
            keyring_core::Error::BadEncoding(Vec::new())
        }
        keyring_core::Error::BadDataFormat(bytes, inner) => {
            drop(Zeroizing::new(bytes));
            keyring_core::Error::BadDataFormat(Vec::new(), inner)
        }
        other => other,
    };
    KeyError::Keychain { action, source }
}

/// Moves the running node's key from the state directory into the keychain (decision 16):
/// writes the entry, reads it back, checks the fingerprint, records the keychain backend,
/// then deletes the state directory's key file. `device` is the config the next start reads
/// and `running` the fingerprint of the key the node runs with. Returns the keychain account.
/// Blocks.
///
/// A start that recorded the keychain but left the key file (a crash before the delete) is
/// finished: the file is deleted when it holds the running key, which the entry still holds.
pub fn store_in_keychain(
    state_dir: &Path,
    device: &DeviceConfig,
    store: &Store,
    keychain: &Keychain,
    running: Fingerprint,
) -> Result<String, KeyError> {
    if let Some(path) = &device.key_file {
        return Err(KeyError::KeyFileNotMoved { path: path.clone() });
    }
    match device.key_backend {
        KeySource::Tpm => return Err(KeyError::NotMovable { reason: SEALED }),
        KeySource::File => {
            return Err(KeyError::NotMovable {
                reason: "syncroh.toml sets key_backend = \"file\"; set it to \"auto\" or \
                         \"keychain\" first, or the next start refuses the moved key",
            });
        }
        KeySource::Auto | KeySource::Keychain => {}
    }
    let recorded = store
        .device_record::<DeviceRecord>()?
        .ok_or(KeyError::BadRecord)?;
    let state_file = state_dir.join(KEY_FILE_NAME);
    let leftover = match recorded.backend {
        KeyBackend::File => false,
        KeyBackend::Keychain if fs::symlink_metadata(&state_file).is_ok() => true,
        KeyBackend::Keychain => {
            return Err(KeyError::NotMovable {
                reason: "the device key is already in the OS keychain",
            });
        }
        KeyBackend::KeyFile => {
            return Err(KeyError::NotMovable {
                reason: "the index store records the device key in device.key_file, which \
                         syncroh never deletes",
            });
        }
        KeyBackend::Tpm => return Err(KeyError::NotMovable { reason: SEALED }),
    };
    let keys = DeviceKeys::from_seed(read_key_file(&state_file)?, KeyBackend::File);
    let found = keys.fingerprint()?;
    if found != running {
        return Err(KeyError::WrongKey {
            recorded: running,
            found,
        });
    }
    check_fingerprint(&recorded, found)?;
    let keychain_store = keychain.required("store-in-keychain needs it")?;
    let account = keychain_account(state_dir)?;
    match read_seed(keychain_store, &account)? {
        Some(existing) if existing.as_bytes() == keys.seed.as_bytes() => {}
        Some(_) => {
            return Err(KeyError::KeychainEntryTaken { account });
        }
        None if leftover => return Err(KeyError::KeychainMissing { account }),
        None => {}
    }
    if !leftover {
        write_seed(keychain_store, &account, &keys.seed)?;
        store.set_device_record(&DeviceRecord {
            backend: KeyBackend::Keychain,
            device: recorded.device,
        })?;
    }
    let io_error = |source| KeyError::Io {
        path: state_file.clone(),
        source,
    };
    fs::remove_file(&state_file).map_err(io_error)?;
    crate::files::sync_parent(&state_file).map_err(io_error)?;
    tracing::info!(
        fingerprint = %found,
        "device key moved into the {}; the key is unchanged",
        KeyBackend::Keychain
    );
    Ok(account)
}

const SEALED: &str = "the device key is sealed to the TPM and stays there";

#[cfg(target_os = "macos")]
mod platform {
    use super::Opened;

    pub(super) const AUTO: bool = true;

    pub(super) fn open() -> Opened {
        let store = apple_native_keyring_store::keychain::Store::new()
            .map_err(|error| format!("the macOS keychain cannot be opened: {error}"))?;
        Ok(store)
    }
}

#[cfg(windows)]
mod platform {
    use std::sync::Arc;

    use keyring_core::{CredentialStore, Entry, Error};

    use super::Opened;
    use super::this_computer::ThisComputer;

    pub(super) const AUTO: bool = true;

    /// Looks for an entry that never exists, because a logon session without the user's password,
    /// such as one over ssh with a key, has no Credential Manager, and only using it shows that.
    pub(super) fn open() -> Opened {
        let unavailable =
            |error| format!("the Windows Credential Manager cannot be opened: {error}");
        let store = windows_native_keyring_store::Store::new().map_err(unavailable)?;
        let store: Arc<CredentialStore> = Arc::new(ThisComputer(store));
        let probe = Entry::new_in_store(&store, super::KEYCHAIN_SERVICE, "probe");
        match probe.and_then(|entry| entry.get_attributes()) {
            Ok(_) | Err(Error::NoEntry) => Ok(store),
            Err(error) => Err(unavailable(error)),
        }
    }
}

#[cfg(any(windows, test))]
mod this_computer {
    use std::any::Any;
    use std::collections::HashMap;
    use std::fmt;
    use std::sync::Arc;

    use keyring_core::api::{CredentialPersistence, CredentialStoreApi};
    use keyring_core::{CredentialStore, Entry, Result};

    /// The Credential Manager with entries that stay on this computer. Its own default,
    /// `Enterprise`, copies them to other computers with a roaming profile, and two computers
    /// must never share one device identity.
    pub(super) struct ThisComputer(pub(super) Arc<CredentialStore>);

    impl CredentialStoreApi for ThisComputer {
        fn vendor(&self) -> String {
            self.0.vendor()
        }

        fn id(&self) -> String {
            self.0.id()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            modifiers: Option<&HashMap<&str, &str>>,
        ) -> Result<Entry> {
            let mut modifiers = modifiers.cloned().unwrap_or_default();
            modifiers.insert("persistence", "Local");
            self.0.build(service, user, Some(&modifiers))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn persistence(&self) -> CredentialPersistence {
            self.0.persistence()
        }

        fn debug_fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.debug_fmt(f)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Mutex;

        use super::*;

        type Modifiers = Vec<(String, String)>;

        /// Notes the modifiers each entry is built with, which the mock store refuses.
        struct Recording(Arc<Mutex<Modifiers>>, Arc<CredentialStore>);

        impl CredentialStoreApi for Recording {
            fn vendor(&self) -> String {
                self.1.vendor()
            }

            fn id(&self) -> String {
                self.1.id()
            }

            fn build(
                &self,
                service: &str,
                user: &str,
                modifiers: Option<&HashMap<&str, &str>>,
            ) -> Result<Entry> {
                self.0.lock().unwrap().extend(
                    modifiers
                        .into_iter()
                        .flatten()
                        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
                );
                self.1.build(service, user, None)
            }

            fn as_any(&self) -> &dyn Any {
                self
            }
        }

        #[test]
        fn every_entry_is_made_for_this_computer_only() {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mock = keyring_core::mock::Store::new().unwrap();
            let store: Arc<CredentialStore> =
                Arc::new(ThisComputer(Arc::new(Recording(seen.clone(), mock))));
            let seed = syncroh_core::crypto::Seed::from_bytes(&[7; 32]);
            super::super::write_seed(&store, "device-seed-test", &seed).unwrap();
            let read = super::super::read_seed(&store, "device-seed-test").unwrap();
            assert_eq!(read.unwrap().as_bytes(), seed.as_bytes());
            let seen = seen.lock().unwrap();
            assert!(!seen.is_empty());
            for modifier in seen.iter() {
                assert_eq!(*modifier, ("persistence".to_owned(), "Local".to_owned()));
            }
        }

        /// Builds an entry without writing it, so nothing reaches the Credential Manager.
        #[cfg(windows)]
        #[test]
        fn the_credential_manager_knows_the_modifier() {
            let store = windows_native_keyring_store::Store::new().unwrap();
            let store: Arc<CredentialStore> = Arc::new(ThisComputer(store));
            let entry = Entry::new_in_store(&store, "syncroh-test", "nobody").unwrap();
            let entry = format!("{entry:?}");
            assert!(entry.contains("persistence: Local"), "{entry}");
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::sync::mpsc;
    use std::time::Duration;

    use secret_service::EncryptionType;
    use secret_service::blocking::SecretService;

    use super::Opened;

    pub(super) const AUTO: bool = true;
    const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

    /// Probes on a thread of its own so a Secret Service that never answers (or waits on an
    /// unlock prompt) costs at most [`PROBE_TIMEOUT`]; such a thread is left to finish.
    ///
    /// Only a session that names its bus counts: zbus would otherwise try
    /// `/run/user/<uid>/bus`, which a system service running as a desktop user could reach
    /// before that user's keyring is unlocked at login.
    pub(super) fn open() -> Opened {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            return Err("no session D-Bus (DBUS_SESSION_BUS_ADDRESS is not set)".to_owned());
        }
        let (sender, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("syncroh-keychain-probe".to_owned())
            .spawn(move || {
                let _ = sender.send(probe());
            })
            .map_err(|error| format!("the Secret Service probe cannot start: {error}"))?;
        receiver.recv_timeout(PROBE_TIMEOUT).unwrap_or_else(|_| {
            Err(format!(
                "the Secret Service did not answer within {} s",
                PROBE_TIMEOUT.as_secs()
            ))
        })
    }

    fn probe() -> Opened {
        let service = SecretService::connect(EncryptionType::Dh)
            .map_err(|error| format!("no Secret Service on the session D-Bus: {error}"))?;
        let collection = service
            .get_default_collection()
            .map_err(|error| format!("the Secret Service has no default collection: {error}"))?;
        let locked = collection.is_locked().map_err(|error| {
            format!("the Secret Service's default collection cannot be checked: {error}")
        })?;
        if locked {
            return Err("the Secret Service's default collection is locked".to_owned());
        }
        let store = zbus_secret_service_keyring_store::Store::new()
            .map_err(|error| format!("the Secret Service cannot be opened: {error}"))?;
        Ok(store)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod platform {
    use super::Opened;

    pub(super) const AUTO: bool = false;

    pub(super) fn open() -> Opened {
        Err("syncroh knows no OS keychain on this platform".to_owned())
    }
}
