// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Device key backends (decisions 25, 37, 48).
//!
//! The device's whole identity is one 32-byte seed. Two keys derive from it through labelled
//! HKDF-SHA-384: the ML-DSA-87 device key ([`DEVICE_KEY_LABEL`]) and the iroh Ed25519 routing
//! key ([`ENDPOINT_KEY_LABEL`]), so the EndpointId is fixed and tied to the device.
//!
//! Backends in M1:
//!
//! - [`KeyBackend::File`]: `device.key` in the state directory, created at first start.
//! - [`KeyBackend::KeyFile`]: the `device.key_file` path from `syncroh.toml`, such as a systemd
//!   credential or an agenix secret, written by `syncroh device keygen`.
//!
//! Both use the same format: the line `syncroh-device-seed 1`, then the seed as 64 lowercase
//! hex digits on the next line. A key file must be a regular file (a symlink to one is fine)
//! owned by this user or root that only its owner may read or write; anything else is
//! refused, as ssh does.
//!
//! The backend and the device fingerprint are recorded in the index store at first start.
//! Later starts must use the same backend kind and find the key there: a missing key is a hard
//! error, never a reason to make a new identity, and a key that does not match the recorded
//! fingerprint is refused. The key file path itself may change.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use syncroh_core::crypto::{CryptoError, Fingerprint, Seed, SigningKey};
use zeroize::Zeroizing;

use crate::store::{Store, StoreError};

pub const KEY_FILE_NAME: &str = "device.key";
pub const DEVICE_KEY_LABEL: &str = "device";
pub const ENDPOINT_KEY_LABEL: &str = "iroh-endpoint";

const HEADER: &str = "syncroh-device-seed 1";
/// Header, newline, 64 hex digits, newline; anything longer is not a key file.
const MAX_FILE_LEN: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyBackend {
    File,
    KeyFile,
}

impl fmt::Display for KeyBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyBackend::File => "file in the state directory",
            KeyBackend::KeyFile => "device.key_file",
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
    #[error("{path} is not a syncroh device key file")]
    BadFormat { path: PathBuf },
    #[error(
        "the device key is missing from its recorded backend ({backend}) at {path}; restore \
         it, or move this device to a new identity on purpose"
    )]
    Missing { backend: KeyBackend, path: PathBuf },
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
    key_file: Option<&Path>,
    store: &Store,
) -> Result<DeviceKeys, KeyError> {
    let (backend, path) = key_location(state_dir, key_file);
    let recorded: Option<DeviceRecord> = store.device_record()?;
    let Some(recorded) = recorded else {
        let seed = match (backend, read_key_file(&path)) {
            (KeyBackend::File, Err(KeyError::Io { source, .. }))
                if source.kind() == io::ErrorKind::NotFound =>
            {
                let seed = Seed::generate()?;
                write_key_file(&path, &seed)?;
                seed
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
    if recorded.backend != backend {
        return Err(KeyError::BackendChanged {
            recorded: recorded.backend,
            configured: backend,
        });
    }
    let seed = read_key_file(&path).map_err(|error| match error {
        KeyError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => {
            KeyError::Missing {
                backend,
                path: path.clone(),
            }
        }
        other => other,
    })?;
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
    Ok(keys)
}

/// The backend and file the device key lives in: `key_file` when set, else `device.key` in
/// the state directory.
pub fn key_location(state_dir: &Path, key_file: Option<&Path>) -> (KeyBackend, PathBuf) {
    match key_file {
        Some(path) => (KeyBackend::KeyFile, path.to_owned()),
        None => (KeyBackend::File, state_dir.join(KEY_FILE_NAME)),
    }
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

/// Reads a key file after checking that only its owner may access it.
pub fn read_key_file(path: &Path) -> Result<Seed, KeyError> {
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
    check_owner_only(path, &meta)?;
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_FILE_LEN as usize));
    (&mut file)
        .take(MAX_FILE_LEN + 1)
        .read_to_end(&mut text)
        .map_err(io_error)?;
    parse_key_file(&text).ok_or_else(|| KeyError::BadFormat {
        path: path.to_owned(),
    })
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

/// The file must belong to this user (or root) and be closed to group and others.
#[cfg(unix)]
fn check_owner_only(path: &Path, meta: &fs::Metadata) -> Result<(), KeyError> {
    let (uid, mode) = crate::files::owner_and_mode(meta);
    if uid != crate::files::effective_uid() && uid != 0 {
        return Err(KeyError::WrongOwner {
            path: path.to_owned(),
            uid,
        });
    }
    if mode & 0o077 != 0 {
        return Err(KeyError::LoosePermissions {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner_only(_: &Path, _: &fs::Metadata) -> Result<(), KeyError> {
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
