// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Names between UTF-16, as Windows stores them, and the bytes the storage layer uses: UTF-8,
//! or for a name with an unpaired surrogate the same encoding applied to that surrogate, which
//! is not valid UTF-8 and so is reported as such.

use std::io;

/// One path component, passed to the filesystem exactly as it is: no trailing dot or space is
/// dropped and no device name such as `CON` is special.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(Vec<u16>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    /// Empty, `.` or `..`.
    NotAComponent,
    /// NTFS and ReFS cannot hold this name. A `:` would name a stream of another file.
    Invalid,
}

impl From<NameError> for io::Error {
    fn from(error: NameError) -> io::Error {
        match error {
            NameError::NotAComponent => {
                io::Error::new(io::ErrorKind::InvalidInput, "not a plain path component")
            }
            NameError::Invalid => io::Error::new(
                io::ErrorKind::InvalidFilename,
                "Windows cannot hold a file of this name",
            ),
        }
    }
}

/// The longest name NTFS and ReFS store, in UTF-16 units.
const MAX_UNITS: usize = 255;

impl Name {
    pub fn from_bytes(bytes: &[u8]) -> Result<Name, NameError> {
        if matches!(bytes, b"" | b"." | b"..") {
            return Err(NameError::NotAComponent);
        }
        let units = to_wide(bytes).ok_or(NameError::Invalid)?;
        let forbidden = |unit: &u16| {
            *unit < 0x20
                || matches!(char::from_u32((*unit).into()), Some(c) if "\\/:*?\"<>|".contains(c))
        };
        if units.len() > MAX_UNITS || units.iter().any(forbidden) {
            return Err(NameError::Invalid);
        }
        Ok(Name(units))
    }

    pub(super) fn units(&self) -> &[u16] {
        &self.0
    }
}

/// The UTF-16 units in a buffer Windows filled.
pub(super) fn units_of(bytes: &[u8]) -> Vec<u16> {
    let (units, _) = bytes.as_chunks::<2>();
    units.iter().map(|unit| u16::from_le_bytes(*unit)).collect()
}

pub(super) fn from_wide(units: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(units.len());
    for unit in char::decode_utf16(units.iter().copied()) {
        match unit {
            Ok(c) => bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            Err(lone) => {
                let unit = lone.unpaired_surrogate();
                bytes.extend([
                    0xE0 | (unit >> 12) as u8,
                    0x80 | (unit >> 6 & 0x3F) as u8,
                    0x80 | (unit & 0x3F) as u8,
                ]);
            }
        }
    }
    bytes
}

/// The inverse of [`from_wide`]; `None` for bytes it never makes.
fn to_wide(bytes: &[u8]) -> Option<Vec<u16>> {
    let mut units = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        let valid = match std::str::from_utf8(rest) {
            Ok(text) => {
                units.extend(text.encode_utf16());
                return Some(units);
            }
            Err(error) => error.valid_up_to(),
        };
        let (text, tail) = rest.split_at(valid);
        units.extend(std::str::from_utf8(text).ok()?.encode_utf16());
        let [0xED, second @ 0xA0..=0xBF, third @ 0x80..=0xBF, after @ ..] = tail else {
            return None;
        };
        units.push(0xD000 | (u16::from(*second) & 0x3F) << 6 | u16::from(*third) & 0x3F);
        rest = after;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_keep_every_unit() {
        let lone = [0x61, 0xD83D, 0x62, 0xDE00];
        for units in [
            "a caf\u{e9} \u{1F600}.txt"
                .encode_utf16()
                .collect::<Vec<_>>(),
            lone.to_vec(),
            "trailing. ".encode_utf16().collect(),
        ] {
            let bytes = from_wide(&units);
            assert_eq!(Name::from_bytes(&bytes).unwrap().units(), units);
        }
        assert!(std::str::from_utf8(&from_wide(&lone)).is_err());
    }

    #[test]
    fn refuses_what_is_not_one_name() {
        for name in ["", ".", ".."] {
            let result = Name::from_bytes(name.as_bytes());
            assert_eq!(result, Err(NameError::NotAComponent), "{name:?}");
        }
        for name in ["a:b", "a\\b", "a/b", "a\0b", "a*", "a\tb"] {
            let result = Name::from_bytes(name.as_bytes());
            assert_eq!(result, Err(NameError::Invalid), "{name:?}");
        }
        assert_eq!(Name::from_bytes(b"\xff"), Err(NameError::Invalid));
        let longest = "\u{e9}".repeat(MAX_UNITS);
        assert!(Name::from_bytes(longest.as_bytes()).is_ok());
        assert!(Name::from_bytes(format!("{longest}a").as_bytes()).is_err());
    }
}
