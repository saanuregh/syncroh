// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Text and paths as the Windows API takes them: UTF-16 with a closing NUL.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// Paths near `MAX_PATH` (260, and 248 for a new directory) need the `\\\\?\\` form, which lifts
/// the limit.
const LONG_PATH: usize = 240;

pub(crate) fn wide(text: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.as_ref().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the text holds a NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// `path`, absolute, in the form that may be longer than `MAX_PATH` when it is long.
pub(crate) fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let absolute = std::path::absolute(path)?;
    let plain = wide(&absolute)?;
    let separator = u16::from(b'\\');
    if plain.len() < LONG_PATH {
        return Ok(plain);
    }
    let (prefix, rest) = match plain.as_slice() {
        // Already `\\?\` or `\\.\`.
        [a, b, kind, d, ..]
            if [*a, *b, *d] == [separator; 3]
                && [u16::from(b'?'), u16::from(b'.')].contains(kind) =>
        {
            return Ok(plain);
        }
        [a, b, ..] if [*a, *b] == [separator; 2] => (r"\\?\UNC\", &plain[2..]),
        _ => (r"\\?\", &plain[..]),
    };
    Ok(prefix.encode_utf16().chain(rest.iter().copied()).collect())
}

/// The UTF-16 units in a buffer Windows filled.
pub(crate) fn units_of(bytes: &[u8]) -> Vec<u16> {
    let (units, _) = bytes.as_chunks::<2>();
    units.iter().map(|unit| u16::from_le_bytes(*unit)).collect()
}

/// The text at `start` up to its NUL.
///
/// # Safety
///
/// `start` must point at a NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide(start: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller promises a NUL ends the string, so every unit up to it is readable.
    while unsafe { *start.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the loop above read these `len` units.
    let units = unsafe { std::slice::from_raw_parts(start, len) };
    std::ffi::OsString::from_wide(units)
        .to_string_lossy()
        .into_owned()
}
