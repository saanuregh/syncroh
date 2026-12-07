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
//!
//! All use the same format: the line `syncroh-device-seed 1`, then the seed as 64 lowercase
//! hex digits on the next line. A key file must be a regular file (a symlink to one is fine)
//! owned by this user or root that only its owner may read or write; anything else is
//! refused, as ssh does. One exception: a systemd credential (`LoadCredential=`), which
//! systemd shows as mode 0440 (an ACL grants the service's user read access) inside
//! `$CREDENTIALS_DIRECTORY`, a directory only the service can reach; its rules are all in
//! `allow_systemd_credential`.
//!
//! The backend and the device fingerprint are recorded in the index store at first start.
//! Later starts must use the same backend kind and find the key there: a missing key is a hard
//! error, never a reason to make a new identity, and a key that does not match the recorded
//! fingerprint is refused. The key file path itself may change. One switch is allowed: from
//! `KeyFile` to `Tpm` when the sealed key has the recorded fingerprint, which is how an
//! existing key is moved into the TPM (decision 17).

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use syncroh_core::crypto::{CryptoError, Fingerprint, Seed, SigningKey};
use zeroize::Zeroizing;

use crate::config::{DeviceConfig, KeySource};
use crate::store::{Store, StoreError};

pub const KEY_FILE_NAME: &str = "device.key";
/// The credential name the TPM backend reads, as given to `systemd-creds encrypt --name`.
pub const TPM_CREDENTIAL_NAME: &str = "device-key";
pub const DEVICE_KEY_LABEL: &str = "device";
pub const ENDPOINT_KEY_LABEL: &str = "iroh-endpoint";

const HEADER: &str = "syncroh-device-seed 1";
/// Header, newline, 64 hex digits, newline; anything longer is not a key file.
const MAX_FILE_LEN: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyBackend {
    File,
    KeyFile,
    Tpm,
}

impl fmt::Display for KeyBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyBackend::File => "file in the state directory",
            KeyBackend::KeyFile => "device.key_file",
            KeyBackend::Tpm => "TPM2-sealed systemd credential",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error(
        "{path} may be read or written by others (mode {mode:o}); allow the owner only \
         (chmod 600)"
    )]
    LoosePermissions { path: PathBuf, mode: u32 },
    #[error("{path} belongs to user {uid}, not to this user or root")]
    WrongOwner { path: PathBuf, uid: u32 },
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
    #[error("key files need Unix permissions, which this platform lacks")]
    Unsupported,
}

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
/// backend recorded in `store` and recording it at first start. Blocks.
pub fn load(
    state_dir: &Path,
    device: &DeviceConfig,
    store: &Store,
) -> Result<DeviceKeys, KeyError> {
    let (backend, path) = key_location(state_dir, device)?;
    load_from(backend, &path, store)
}

fn load_from(backend: KeyBackend, path: &Path, store: &Store) -> Result<DeviceKeys, KeyError> {
    let recorded: Option<DeviceRecord> = store.device_record()?;
    let Some(recorded) = recorded else {
        let seed = match (backend, read_key_file(path)) {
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
        };
        let keys = DeviceKeys::from_seed(seed, backend);
        store.set_device_record(&DeviceRecord {
            backend,
            device: keys.fingerprint()?.as_bytes().to_vec(),
        })?;
        return Ok(keys);
    };
    // The one allowed switch (decision 17): an existing key file moved into the TPM. It is
    // read and checked below like any key before the new backend is recorded.
    let sealing = recorded.backend == KeyBackend::KeyFile && backend == KeyBackend::Tpm;
    if recorded.backend != backend && !sealing {
        return Err(KeyError::BackendChanged {
            recorded: recorded.backend,
            configured: backend,
        });
    }
    let seed = read_key_file(path).map_err(|error| missing_error(backend, path, error))?;
    let keys = DeviceKeys::from_seed(seed, backend);
    let recorded_fp: [u8; 48] = recorded
        .device
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::BadRecord)?;
    let recorded_fp = Fingerprint::from_bytes(recorded_fp);
    let found = keys.fingerprint()?;
    if found != recorded_fp {
        return Err(KeyError::WrongKey {
            recorded: recorded_fp,
            found,
        });
    }
    if sealing {
        store.set_device_record(&DeviceRecord {
            backend,
            device: recorded.device,
        })?;
        tracing::info!(
            fingerprint = %found,
            "device key backend changed from {} to {backend}; the key is unchanged",
            KeyBackend::KeyFile
        );
    }
    Ok(keys)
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
        KeyBackend::File | KeyBackend::KeyFile => KeyError::Missing {
            backend,
            path: path.to_owned(),
        },
    }
}

/// The backend and file the device key lives in: the sealed credential with
/// `key_backend = "tpm"`, else `key_file` when set, else `device.key` in the state directory.
pub fn key_location(
    state_dir: &Path,
    device: &DeviceConfig,
) -> Result<(KeyBackend, PathBuf), KeyError> {
    let credentials = std::env::var_os(CREDENTIALS_DIRECTORY).map(PathBuf::from);
    key_location_with(state_dir, device, credentials.as_deref())
}

fn key_location_with(
    state_dir: &Path,
    device: &DeviceConfig,
    credentials: Option<&Path>,
) -> Result<(KeyBackend, PathBuf), KeyError> {
    Ok(match (device.key_backend, &device.key_file) {
        (KeySource::Tpm, _) => {
            let dir = credentials.ok_or_else(|| KeyError::TpmCredentialMissing {
                detail: format!("{CREDENTIALS_DIRECTORY} is not set"),
            })?;
            (KeyBackend::Tpm, dir.join(TPM_CREDENTIAL_NAME))
        }
        (KeySource::File, Some(path)) => (KeyBackend::KeyFile, path.clone()),
        (KeySource::File, None) => (KeyBackend::File, state_dir.join(KEY_FILE_NAME)),
    })
}

/// Writes a new key file readable by its owner only (`syncroh device keygen`); fails if the
/// file exists.
pub fn write_key_file(path: &Path, seed: &Seed) -> Result<(), KeyError> {
    let io_error = |source: io::Error| match source.kind() {
        io::ErrorKind::AlreadyExists => KeyError::Exists {
            path: path.to_owned(),
        },
        _ => KeyError::Io {
            path: path.to_owned(),
            source,
        },
    };
    let mut text = Zeroizing::new(String::with_capacity(MAX_FILE_LEN as usize));
    text.push_str(HEADER);
    text.push('\n');
    for byte in seed.as_bytes() {
        text.push(hex_digit(byte >> 4));
        text.push(hex_digit(byte & 0xf));
    }
    text.push('\n');
    let mut file = create_owner_only(path).map_err(io_error)?;
    file.write_all(text.as_bytes()).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    crate::files::sync_parent(path).map_err(io_error)
}

/// Reads a key file after checking that only its owner may access it, or that it is a
/// systemd credential in `$CREDENTIALS_DIRECTORY` (see the module docs).
pub fn read_key_file(path: &Path) -> Result<Seed, KeyError> {
    let credentials = std::env::var_os(CREDENTIALS_DIRECTORY).map(PathBuf::from);
    read_key_file_with(path, credentials.as_deref())
}

/// The environment variable in which systemd names a service's credentials directory.
pub const CREDENTIALS_DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

fn read_key_file_with(path: &Path, credentials: Option<&Path>) -> Result<Seed, KeyError> {
    let io_error = |source| KeyError::Io {
        path: path.to_owned(),
        source,
    };
    // Non-blocking, so a FIFO or device at the path cannot hold the open; `fstat` then
    // refuses anything but a regular file before a byte is read.
    let mut file = open_nonblocking(path).map_err(io_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err(KeyError::NotAFile {
            path: path.to_owned(),
        });
    }
    check_owner_only(path, &meta, credentials)?;
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_FILE_LEN as usize));
    (&mut file)
        .take(MAX_FILE_LEN + 1)
        .read_to_end(&mut text)
        .map_err(io_error)?;
    parse_key_file(&text).ok_or_else(|| KeyError::BadFormat {
        path: path.to_owned(),
    })
}

/// Reads a secret that is not a device key, such as the recovery words of `--words-file`,
/// with the key file's checks but no credential exception: a regular file, opened without
/// blocking (so a FIFO cannot hang the read), owned by this user or root, and closed to group
/// and others. Reads at most `max_len` bytes.
pub fn read_owner_only_file(path: &Path, max_len: u64) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let io_error = |source| KeyError::Io {
        path: path.to_owned(),
        source,
    };
    let mut file = open_nonblocking(path).map_err(io_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err(KeyError::NotAFile {
            path: path.to_owned(),
        });
    }
    check_owner_only(path, &meta, None)?;
    let mut data = Zeroizing::new(Vec::new());
    (&mut file)
        .take(max_len)
        .read_to_end(&mut data)
        .map_err(io_error)?;
    Ok(data)
}

fn parse_key_file(text: &[u8]) -> Option<Seed> {
    let rest = text.strip_prefix(HEADER.as_bytes())?.strip_prefix(b"\n")?;
    let digits = rest.strip_suffix(b"\n").unwrap_or(rest);
    if digits.len() != 64 {
        return None;
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = (hex_value(*high)? << 4) | hex_value(*low)?;
    }
    Some(Seed::from_bytes(&bytes))
}

fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble)])
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

#[cfg(unix)]
fn open_nonblocking(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
}

#[cfg(not(unix))]
fn open_nonblocking(path: &Path) -> io::Result<fs::File> {
    fs::File::open(path)
}

/// The file must belong to this user (or root) and be closed to group and others, unless
/// [`allow_systemd_credential`] accepts it.
#[cfg(unix)]
fn check_owner_only(
    path: &Path,
    meta: &fs::Metadata,
    credentials: Option<&Path>,
) -> Result<(), KeyError> {
    let (uid, mode) = crate::files::owner_and_mode(meta);
    if uid != crate::files::effective_uid() && uid != 0 {
        return Err(KeyError::WrongOwner {
            path: path.to_owned(),
            uid,
        });
    }
    if mode & 0o077 == 0 {
        return Ok(());
    }
    allow_systemd_credential(path, meta, credentials)
}

/// The one exception to owner-only key files (decision 25), for systemd's `LoadCredential=`:
/// systemd copies a credential as a root-owned file of mode 0400 into a per-unit directory
/// made 0700 then read-only (0500), and grants the service's user read access with ACL
/// entries, which show in the group bits (0440 and 0550); without ACL support it hands both to
/// the user instead (`src/core/exec-credential.c`). So a file may have group read here when
/// all of these hold, else it is refused:
///
/// - its path, resolved once, lies below `$CREDENTIALS_DIRECTORY`, resolved once;
/// - that directory belongs to this user or root, group and others cannot write it, and
///   others have no access to it;
/// - the resolved path is the very file that was opened (device and inode);
/// - only its owner may write it, and others have no access.
///
/// Removing this function and its call (and the `$CREDENTIALS_DIRECTORY` lookup in
/// [`read_key_file`]) restores owner-only key files everywhere.
#[cfg(unix)]
fn allow_systemd_credential(
    path: &Path,
    opened: &fs::Metadata,
    credentials: Option<&Path>,
) -> Result<(), KeyError> {
    use std::os::unix::fs::MetadataExt;
    let (_, mode) = crate::files::owner_and_mode(opened);
    let loose = || KeyError::LoosePermissions {
        path: path.to_owned(),
        mode,
    };
    let Some(dir) = credentials else {
        return Err(loose());
    };
    let (Ok(resolved), Ok(dir)) = (fs::canonicalize(path), fs::canonicalize(dir)) else {
        return Err(loose());
    };
    if resolved == dir || !resolved.starts_with(&dir) {
        return Err(loose());
    }
    let refuse = |reason| KeyError::CredentialRefused {
        path: path.to_owned(),
        reason,
    };
    let dir_meta = fs::metadata(&dir).map_err(|_| refuse("the directory cannot be read"))?;
    let (dir_uid, dir_mode) = crate::files::owner_and_mode(&dir_meta);
    if !dir_meta.is_dir() {
        return Err(refuse("$CREDENTIALS_DIRECTORY is not a directory"));
    }
    if dir_uid != crate::files::effective_uid() && dir_uid != 0 {
        return Err(refuse("the directory belongs to another user"));
    }
    if dir_mode & 0o027 != 0 {
        return Err(refuse(
            "group may write the directory, or others may access it",
        ));
    }
    let found = fs::metadata(&resolved).map_err(|_| refuse("the file cannot be read"))?;
    if (found.dev(), found.ino()) != (opened.dev(), opened.ino()) {
        return Err(refuse("the file changed while it was opened"));
    }
    if mode & 0o027 != 0 {
        return Err(refuse(
            "only its owner may write it and only owner and group read it",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner_only(_: &Path, _: &fs::Metadata, _: Option<&Path>) -> Result<(), KeyError> {
    Err(KeyError::Unsupported)
}

#[cfg(unix)]
fn create_owner_only(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_owner_only(_: &Path) -> io::Result<fs::File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "key files need Unix permissions",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A key file as systemd's `LoadCredential=` makes it: mode 0440 in the credentials
    /// directory. It is accepted there and nowhere else, and only while the directory is closed
    /// to writers other than its owner.
    #[test]
    fn systemd_credentials_may_be_group_readable() {
        let dir = tempfile::TempDir::new().unwrap();
        let credentials = dir.path().join("credentials");
        fs::create_dir(&credentials).unwrap();
        let seed = Seed::from_bytes(&[5; 32]);
        let key = credentials.join("device-key");
        write_key_file(&key, &seed).unwrap();
        chmod(&key, 0o440);
        chmod(&credentials, 0o500);

        let read = read_key_file_with(&key, Some(&credentials)).unwrap();
        assert_eq!(read.as_bytes(), seed.as_bytes());

        let error = read_key_file_with(&key, None).err().unwrap();
        assert!(
            matches!(error, KeyError::LoosePermissions { mode: 0o440, .. }),
            "{error:?}"
        );
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let error = read_key_file_with(&key, Some(&elsewhere)).err().unwrap();
        assert!(
            matches!(error, KeyError::LoosePermissions { .. }),
            "{error:?}"
        );

        // A symlink from outside that resolves into the directory is the credential itself.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        assert!(read_key_file_with(&link, Some(&credentials)).is_ok());

        chmod(&credentials, 0o770);
        let error = read_key_file_with(&key, Some(&credentials)).err().unwrap();
        assert!(
            matches!(error, KeyError::CredentialRefused { .. }),
            "{error:?}"
        );
        chmod(&credentials, 0o700);

        chmod(&key, 0o444);
        let error = read_key_file_with(&key, Some(&credentials)).err().unwrap();
        assert!(
            matches!(error, KeyError::CredentialRefused { .. }),
            "{error:?}"
        );
        chmod(&key, 0o460);
        let error = read_key_file_with(&key, Some(&credentials)).err().unwrap();
        assert!(
            matches!(error, KeyError::CredentialRefused { .. }),
            "{error:?}"
        );
    }

    fn key(dir: &Path, name: &str, byte: u8) -> PathBuf {
        let path = dir.join(name);
        write_key_file(&path, &Seed::from_bytes(&[byte; 32])).unwrap();
        path
    }

    fn recorded_backend(store: &Store) -> KeyBackend {
        store
            .device_record::<DeviceRecord>()
            .unwrap()
            .unwrap()
            .backend
    }

    /// Moving an existing key into the TPM (decision 17): the sealed copy of the same key is
    /// accepted and its backend recorded, after which the plain file is a backend switch.
    #[test]
    fn key_file_moves_to_tpm_with_the_same_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path().join("index")).unwrap();
        let plain = key(dir.path(), "plain.key", 7);
        let before = load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
        let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 7);

        let after = load_from(KeyBackend::Tpm, &sealed, &store).unwrap();
        assert_eq!(after.backend(), KeyBackend::Tpm);
        assert_eq!(after.fingerprint().unwrap(), before.fingerprint().unwrap());
        assert_eq!(recorded_backend(&store), KeyBackend::Tpm);
        assert!(load_from(KeyBackend::Tpm, &sealed, &store).is_ok());

        let error = load_from(KeyBackend::KeyFile, &plain, &store).unwrap_err();
        assert!(
            matches!(
                error,
                KeyError::BackendChanged {
                    recorded: KeyBackend::Tpm,
                    configured: KeyBackend::KeyFile
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn tpm_with_another_key_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path().join("index")).unwrap();
        let plain = key(dir.path(), "plain.key", 7);
        load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
        let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 8);

        let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
        assert!(matches!(error, KeyError::WrongKey { .. }), "{error:?}");
        assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
    }

    /// Only a key file moves to the TPM; the state directory's own key does not.
    #[test]
    fn state_directory_key_does_not_move_to_tpm() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path().join("index")).unwrap();
        let created = load_from(KeyBackend::File, &dir.path().join(KEY_FILE_NAME), &store).unwrap();
        let sealed = dir.path().join(TPM_CREDENTIAL_NAME);
        write_key_file(&sealed, &created.seed).unwrap();

        let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
        assert!(
            matches!(
                error,
                KeyError::BackendChanged {
                    recorded: KeyBackend::File,
                    configured: KeyBackend::Tpm
                }
            ),
            "{error:?}"
        );
        assert_eq!(recorded_backend(&store), KeyBackend::File);
    }

    /// A missing sealed key is a hard error naming the sealing unit, never a new key.
    #[test]
    fn missing_tpm_credential_names_the_sealing_unit() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path().join("index")).unwrap();
        let sealed = dir.path().join(TPM_CREDENTIAL_NAME);

        let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
        let text = error.to_string();
        assert!(
            matches!(error, KeyError::TpmCredentialMissing { .. }),
            "{error:?}"
        );
        assert!(text.contains("syncroh-keyseal.service"), "{text}");
        assert!(text.contains("never creates"), "{text}");
        assert!(!sealed.exists());
        assert!(store.device_record::<DeviceRecord>().unwrap().is_none());

        let plain = key(dir.path(), "plain.key", 7);
        load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
        load_from(KeyBackend::Tpm, &key(dir.path(), "sealed", 7), &store).unwrap();
        let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
        assert!(
            matches!(error, KeyError::TpmCredentialMissing { .. }),
            "{error:?}"
        );

        let device = DeviceConfig {
            name: "a".to_owned(),
            key_file: None,
            key_backend: KeySource::Tpm,
        };
        let error = key_location_with(dir.path(), &device, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("CREDENTIALS_DIRECTORY is not set"),
            "{error}"
        );
        let (backend, path) = key_location_with(dir.path(), &device, Some(dir.path())).unwrap();
        assert_eq!((backend, path), (KeyBackend::Tpm, sealed));
    }
}
