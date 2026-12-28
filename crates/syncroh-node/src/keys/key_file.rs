// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The key file format, and the owner-only checks on key files with the systemd credential
//! exception (see the [`super`] module docs).

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use syncroh_core::crypto::Seed;
use zeroize::Zeroizing;

use super::KeyError;

const HEADER: &str = "syncroh-device-seed 1";
/// Header, newline, 64 hex digits, newline; anything longer is not a key file.
const MAX_FILE_LEN: u64 = 128;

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
    let text = key_file_text(seed);
    let mut file = crate::files::create_owner_only(path).map_err(io_error)?;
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

pub(super) fn read_key_file_with(
    path: &Path,
    credentials: Option<&Path>,
) -> Result<Seed, KeyError> {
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
    check_owner_only(path, &file, &meta, credentials)?;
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
/// and others (on Windows, to other accounts). Reads at most `max_len` bytes.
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
    check_owner_only(path, &file, &meta, None)?;
    let mut data = Zeroizing::new(Vec::new());
    (&mut file)
        .take(max_len)
        .read_to_end(&mut data)
        .map_err(io_error)?;
    Ok(data)
}

/// The key file format, which the keychain entry holds too.
pub(super) fn key_file_text(seed: &Seed) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(MAX_FILE_LEN as usize));
    text.push_str(HEADER);
    text.push('\n');
    for byte in seed.as_bytes() {
        text.push(hex_digit(byte >> 4));
        text.push(hex_digit(byte & 0xf));
    }
    text.push('\n');
    text
}

pub(super) fn parse_key_file(text: &[u8]) -> Option<Seed> {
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

/// Opening never waits here, and asking for the metadata of a pipe or device fails.
#[cfg(windows)]
fn open_nonblocking(path: &Path) -> io::Result<fs::File> {
    fs::File::open(path)
}

/// The file must belong to this user (or root) and be closed to group and others, unless
/// [`allow_systemd_credential`] accepts it.
#[cfg(unix)]
fn check_owner_only(
    path: &Path,
    _: &fs::File,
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
/// [`super::read_key_file`]) restores owner-only key files everywhere.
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

/// The file must belong to this user, SYSTEM or Administrators, and its access list must let in
/// nobody else, as OpenSSH asks of its keys on Windows. There are no systemd credentials here.
#[cfg(windows)]
fn check_owner_only(
    path: &Path,
    file: &fs::File,
    _: &fs::Metadata,
    _: Option<&Path>,
) -> Result<(), KeyError> {
    use syncroh_windows::security::{Exposure, exposure};
    let path = path.to_owned();
    match exposure(file) {
        Ok(None) => Ok(()),
        Ok(Some(Exposure::Owner(uid))) => Err(KeyError::WrongOwner { path, uid }),
        Ok(Some(Exposure::Access(user))) => Err(KeyError::OpenToOthers { path, user }),
        Err(source) => Err(KeyError::Io { path, source }),
    }
}
