// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Directory listings.

use std::fs::File;
use std::mem::{offset_of, size_of};
use std::{io, ptr};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_ID_BOTH_DIR_INFORMATION as Entry, FileIdBothDirectoryInformation, NtQueryDirectoryFile,
};
use windows_sys::Win32::Foundation::{STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::names::from_wide;
use super::status::{Error, check};
use super::{Kind, Traits, raw, unix_ns};
use crate::text::units_of;

/// One directory entry. NTFS updates sizes and times here only when a file is closed, and only
/// under the name it was opened by, so they can be older than [`super::stat`]'s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The name's bytes; see [`super::Name`] for the encoding.
    pub name: Vec<u8>,
    pub traits: Traits,
    /// The entry exists only in the program that provides it; opening it creates it on disk.
    pub on_demand: bool,
    pub size: u64,
    pub written_ns: i64,
}

const BUFFER_BYTES: usize = 64 * 1024;

/// Every entry of the directory except `.` and `..`. Needs a handle opened with
/// [`super::Access::List`]; one that others list too would give each a part of the entries.
pub fn list(dir: &File) -> Result<Vec<Listed>, Error> {
    let mut entries = Vec::new();
    let mut buffer = vec![0u64; BUFFER_BYTES / size_of::<u64>()];
    let mut first = true;
    loop {
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: `buffer` is writable for the length passed and aligned to 8 bytes, as this
        // class needs. The handle is synchronous, so nothing is written after the call. There
        // is no event, completion routine or name filter.
        let status = unsafe {
            NtQueryDirectoryFile(
                raw(dir),
                ptr::null_mut(),
                None,
                ptr::null(),
                &mut io,
                buffer.as_mut_ptr().cast(),
                BUFFER_BYTES as u32,
                FileIdBothDirectoryInformation,
                0,
                ptr::null(),
                u8::from(first),
            )
        };
        if status == STATUS_NO_MORE_FILES || (first && status == STATUS_NO_SUCH_FILE) {
            return Ok(entries);
        }
        check(status).map_err(|error| match error {
            // The directory is open, so it is not missing; this must not read as empty.
            Error::NotFound => Error::from_io(io::Error::other("the directory is unavailable")),
            error => error,
        })?;
        first = false;
        let filled = io.Information.min(BUFFER_BYTES);
        // SAFETY: the buffer holds `BUFFER_BYTES` initialised bytes, `filled` is no more than
        // that, and any bytes are valid as `u8`.
        let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), filled) };
        parse(bytes, &mut entries).ok_or_else(|| {
            Error::from_io(io::Error::new(
                io::ErrorKind::InvalidData,
                "unreadable directory listing",
            ))
        })?;
    }
}

/// Reads the entries of one filled buffer; `None` when it is cut short.
fn parse(mut bytes: &[u8], entries: &mut Vec<Listed>) -> Option<()> {
    while !bytes.is_empty() {
        let long = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        let wide = |at: usize| Some(i64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
        let name_at = offset_of!(Entry, FileName);
        let name_len = long(offset_of!(Entry, FileNameLength))? as usize;
        let units = units_of(bytes.get(name_at..name_at.checked_add(name_len)?)?);
        let name = from_wide(&units);
        if name != b"." && name != b".." {
            let attributes = long(offset_of!(Entry, FileAttributes))?;
            // Holds the tag of a reparse point, and the size of the extended attributes of
            // anything else.
            let ea_or_tag = long(offset_of!(Entry, EaSize))?;
            let traits = Traits::new(attributes, ea_or_tag);
            entries.push(Listed {
                name,
                traits,
                on_demand: on_demand(attributes, ea_or_tag, traits.kind),
                size: wide(offset_of!(Entry, EndOfFile))?.unsigned_abs(),
                written_ns: unix_ns(wide(offset_of!(Entry, LastWriteTime))?),
            });
        }
        match long(offset_of!(Entry, NextEntryOffset))? as usize {
            0 => break,
            next => bytes = bytes.get(next..)?,
        }
    }
    Some(())
}

/// `FILE_ATTRIBUTE_RECALL_ON_OPEN` shares its value with `FILE_ATTRIBUTE_EA`, which marks a file
/// that has extended attributes; the size of those tells them apart. Links and cloud files,
/// which have a tag instead, are always on disk.
fn on_demand(attributes: u32, ea_or_tag: u32, kind: Kind) -> bool {
    let reparse = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let provided = if reparse {
        matches!(kind, Kind::Foreign { .. })
    } else {
        ea_or_tag == 0
    };
    provided && attributes & FILE_ATTRIBUTE_RECALL_ON_OPEN != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry's bytes, padded to 8, with the offset to the next one when there is one.
    fn entry(name: &[u16], attributes: u32, ea_or_tag: u32, last: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; offset_of!(Entry, FileName)];
        let mut put = |at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(offset_of!(Entry, FileAttributes), attributes);
        put(offset_of!(Entry, EaSize), ea_or_tag);
        put(offset_of!(Entry, FileNameLength), name.len() as u32 * 2);
        put(offset_of!(Entry, EndOfFile), 7);
        bytes.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        if !last {
            let next = bytes.len() as u32;
            bytes[..4].copy_from_slice(&next.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn entries_are_parsed() {
        let mut bytes = entry(&[0x2E], 0x10, 0, false);
        bytes.extend(entry(&[0x61, 0xD800], 0x20, 0, false));
        bytes.extend(entry(
            &[0x62],
            0x20 | FILE_ATTRIBUTE_RECALL_ON_OPEN,
            12,
            false,
        ));
        bytes.extend(entry(
            &[0x63],
            0x20 | FILE_ATTRIBUTE_RECALL_ON_OPEN,
            0,
            true,
        ));
        let mut entries = Vec::new();
        parse(&bytes, &mut entries).unwrap();
        let seen: Vec<_> = entries
            .iter()
            .map(|entry| (entry.name.as_slice(), entry.on_demand, entry.size))
            .collect();
        let expected = [
            (&b"a\xED\xA0\x80"[..], false, 7),
            (b"b", false, 7),
            (b"c", true, 7),
        ];
        assert_eq!(seen, expected);
        assert!(parse(&bytes[..bytes.len() - 8], &mut Vec::new()).is_none());
    }
}
