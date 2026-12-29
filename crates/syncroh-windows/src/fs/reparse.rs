// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reparse points: links, mount points, and placeholders that another program fills in.

use std::fs::File;
use std::io;
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT,
    MAXIMUM_REPARSE_DATA_BUFFER_SIZE,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows_sys::Win32::System::SystemServices::{
    IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_MASK, IO_REPARSE_TAG_SYMLINK,
};

use super::names::from_wide;
use super::{raw, status};
use crate::text::units_of;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    /// A junction, a mount point, or a reparse point this program does not know, such as one of
    /// an archiving or deduplication service. What is behind it is not part of this directory.
    Foreign {
        dir: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Traits {
    pub kind: Kind,
    /// The entry belongs to a cloud storage program such as OneDrive.
    pub cloud: bool,
    /// Reading the file, or listing the directory, would download it.
    pub cloud_only: bool,
}

impl Traits {
    /// `tag` counts only when `attributes` mark a reparse point.
    pub(super) fn new(attributes: u32, tag: u32) -> Traits {
        let dir = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let plain = if dir { Kind::Dir } else { Kind::File };
        let reparse = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        let cloud = reparse && tag & !IO_REPARSE_TAG_CLOUD_MASK == IO_REPARSE_TAG_CLOUD;
        let kind = match tag {
            _ if !reparse || cloud => plain,
            IO_REPARSE_TAG_SYMLINK => Kind::Symlink,
            _ => Kind::Foreign { dir },
        };
        Traits {
            kind,
            cloud,
            cloud_only: attributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS != 0,
        }
    }
}

/// The target of a symbolic link opened with [`super::Reparse::Open`]: a relative one with `/`
/// separators, as other systems write it, an absolute one as Windows shows it.
pub fn read_link(link: &File) -> io::Result<Vec<u8>> {
    // The buffer holds `u32`s first; its alignment is theirs.
    let mut buffer = vec![0u32; MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize / 4];
    let mut returned = 0u32;
    // SAFETY: the output buffer is writable for exactly the length passed, `returned` is a valid
    // place for the count, and the handle is synchronous, so nothing is written later.
    let ok = unsafe {
        DeviceIoControl(
            raw(link),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            MAXIMUM_REPARSE_DATA_BUFFER_SIZE,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(status::last_error());
    }
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    let data = bytes.get(..returned as usize).unwrap_or(&bytes);
    parse_symlink(data)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unreadable symbolic link"))
}

/// `REPARSE_DATA_BUFFER` with its `SymbolicLinkReparseBuffer`: tag, data length and a reserved
/// field; offset and length of the substitute name and of the print name; flags; the names.
fn parse_symlink(data: &[u8]) -> Option<Vec<u8>> {
    const SYMLINK_FLAG_RELATIVE: u32 = 1;
    const NAMES_AT: usize = 20;
    let short = |at: usize| Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let long = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    if long(0)? != IO_REPARSE_TAG_SYMLINK {
        return None;
    }
    let name = |at: usize| {
        let start = NAMES_AT + usize::from(short(at)?);
        Some(units_of(
            data.get(start..start + usize::from(short(at + 2)?))?,
        ))
    };
    // The print name may be missing; the substitute name is what Windows follows.
    let (substitute, print) = (name(8)?, name(12)?);
    let shown = if print.is_empty() { substitute } else { print };
    if shown.is_empty() {
        return None;
    }
    let mut target = from_wide(&shown);
    if long(16)? & SYMLINK_FLAG_RELATIVE != 0 {
        for byte in &mut target {
            if *byte == b'\\' {
                *byte = b'/';
            }
        }
    }
    Some(target)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_READONLY,
    };
    use windows_sys::Win32::System::SystemServices::{
        IO_REPARSE_TAG_CLOUD_6, IO_REPARSE_TAG_DEDUP, IO_REPARSE_TAG_MOUNT_POINT,
    };

    use super::*;

    const FILE: u32 = FILE_ATTRIBUTE_ARCHIVE;
    const DIR: u32 = FILE_ATTRIBUTE_DIRECTORY;
    const REPARSE: u32 = FILE_ATTRIBUTE_REPARSE_POINT;

    #[test]
    fn kinds_come_from_attributes_and_tag() {
        let traits = |attributes, tag| Traits::new(attributes, tag);
        assert_eq!(traits(FILE | FILE_ATTRIBUTE_READONLY, 0).kind, Kind::File);
        assert_eq!(traits(DIR, 0).kind, Kind::Dir);
        for attributes in [FILE | REPARSE, DIR | REPARSE] {
            let link = traits(attributes, IO_REPARSE_TAG_SYMLINK);
            assert_eq!(link.kind, Kind::Symlink);
        }
        let junction = traits(DIR | REPARSE, IO_REPARSE_TAG_MOUNT_POINT);
        assert_eq!(junction.kind, Kind::Foreign { dir: true });
        let dedup = traits(FILE | REPARSE, IO_REPARSE_TAG_DEDUP);
        assert_eq!(dedup.kind, Kind::Foreign { dir: false });
        // Without the attribute the tag field holds something else.
        assert_eq!(traits(FILE, IO_REPARSE_TAG_MOUNT_POINT).kind, Kind::File);
    }

    #[test]
    fn cloud_files_are_ordinary_once_downloaded() {
        let local = Traits::new(FILE | REPARSE, IO_REPARSE_TAG_CLOUD_6);
        let expected = Traits {
            kind: Kind::File,
            cloud: true,
            cloud_only: false,
        };
        assert_eq!(local, expected);
        let recall = FILE | REPARSE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        let remote = Traits::new(recall, IO_REPARSE_TAG_CLOUD_6);
        assert!(remote.cloud_only && remote.kind == Kind::File);
    }

    /// A symbolic link's data as Windows returns it.
    fn link_data(substitute: &str, print: &str, relative: bool) -> Vec<u8> {
        let wide = |text: &str| -> Vec<u8> {
            text.encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect()
        };
        let (substitute, print) = (wide(substitute), wide(print));
        let mut data = IO_REPARSE_TAG_SYMLINK.to_le_bytes().to_vec();
        let shorts = [
            12 + substitute.len() + print.len(),
            0,
            0,
            substitute.len(),
            substitute.len(),
            print.len(),
        ];
        data.extend(shorts.iter().flat_map(|n| (*n as u16).to_le_bytes()));
        data.extend(u32::from(relative).to_le_bytes());
        data.extend(substitute);
        data.extend(print);
        data
    }

    #[test]
    fn link_targets_are_parsed() {
        let target = |data: &[u8]| parse_symlink(data).map(|t| String::from_utf8(t).unwrap());
        let relative = link_data("..\\docs\\a.txt", "..\\docs\\a.txt", true);
        assert_eq!(target(&relative).as_deref(), Some("../docs/a.txt"));
        let absolute = link_data("\\??\\C:\\docs", "C:\\docs", false);
        assert_eq!(target(&absolute).as_deref(), Some("C:\\docs"));
        assert_eq!(
            target(&link_data("a.txt", "", true)).as_deref(),
            Some("a.txt")
        );
        assert_eq!(target(&relative[..relative.len() - 4]), None);
        assert_eq!(target(&relative[..10]), None);
        assert_eq!(target(&link_data("", "", true)), None);
    }
}
