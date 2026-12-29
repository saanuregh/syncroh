// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Files opened relative to a directory handle, without following links.
//!
//! Every open names one component below an open directory, so a link that appears in a path
//! between a check and a use is never followed, and `MAX_PATH` does not apply. Every handle
//! shares reading, writing and deleting: this program never keeps another one from using a
//! file. Calls that can report an entry as missing go to `ntdll`, because the Win32 layer turns
//! other failures, such as a drive that was unplugged, into "file not found" too.

mod listing;
mod names;
mod reparse;
mod status;

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem as wdk;
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, OBJ_CASE_INSENSITIVE, STATUS_FILE_IS_A_DIRECTORY,
    UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem as win32;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

pub use listing::{Listed, list};
pub use names::{Name, NameError};
pub use reparse::{Kind, Traits, read_link};
pub use status::{Error, in_use};

use crate::text::units_of;
use status::{check, unsupported};

/// What a handle is opened for. Each access also reads attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Only metadata. Such a handle never conflicts with how others opened the file.
    Attributes,
    /// Opens entries below a directory.
    Traverse,
    /// Lists a directory, and opens entries below it.
    List,
    /// Lets a directory be flushed.
    FlushDir,
    Read,
    Write,
    WriteAttributes,
    /// Renames or deletes the entry.
    Delete,
}

impl Access {
    fn mask(self) -> u32 {
        let extra = match self {
            Access::Attributes => 0,
            Access::Traverse => win32::FILE_TRAVERSE,
            Access::List => win32::FILE_TRAVERSE | win32::FILE_LIST_DIRECTORY,
            Access::FlushDir => win32::FILE_ADD_FILE,
            Access::Read => win32::FILE_READ_DATA,
            Access::Write => win32::FILE_WRITE_DATA | win32::FILE_WRITE_ATTRIBUTES,
            Access::WriteAttributes => win32::FILE_WRITE_ATTRIBUTES,
            Access::Delete => win32::DELETE,
        };
        extra | win32::FILE_READ_ATTRIBUTES | win32::SYNCHRONIZE
    }
}

/// What opening an entry that is a reparse point gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reparse {
    /// The link or placeholder itself.
    Open,
    /// What the filter that owns it makes of it. A link is followed, so the caller must compare
    /// the opened file's [`Stat::id`] with the entry's own.
    Follow,
}

/// What a new entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum New {
    File,
    Dir,
    HiddenDir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub traits: Traits,
    pub size: u64,
    /// The last write and the last change of any kind, in nanoseconds since 1970.
    pub written_ns: i64,
    pub changed_ns: i64,
    pub volume: u64,
    /// The file's 128-bit id, folded to 64 bits; on NTFS the upper half is zero and the id is
    /// exact.
    pub id: u64,
}

/// 1970-01-01 in 100 ns steps since 1601-01-01.
const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;

fn unix_ns(ticks: i64) -> i64 {
    ticks.saturating_sub(UNIX_EPOCH_TICKS).saturating_mul(100)
}

/// At least 1: a zero time means "leave it as it is", and there is none before 1601.
fn ticks(unix_ns: i64) -> i64 {
    unix_ns
        .div_euclid(100)
        .saturating_add(UNIX_EPOCH_TICKS)
        .max(1)
}

fn fold_id(id: [u8; 16]) -> u64 {
    let id = u128::from_le_bytes(id);
    let (low, high) = (id as u64, (id >> 64) as u64);
    low ^ high.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn raw(file: &File) -> HANDLE {
    file.as_raw_handle()
}

/// Opens the directory at `path`, following links in it as the user wrote it.
pub fn open_root(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(Access::List.mask())
        .share_mode(SHARE_ALL)
        .custom_flags(win32::FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

const SHARE_ALL: u32 = win32::FILE_SHARE_READ | win32::FILE_SHARE_WRITE | win32::FILE_SHARE_DELETE;

/// Opens the existing entry `name` in `dir`.
pub fn open(dir: &File, name: &Name, access: Access, reparse: Reparse) -> Result<File, Error> {
    let mut options = match access {
        Access::Traverse | Access::List | Access::FlushDir => wdk::FILE_DIRECTORY_FILE,
        Access::Attributes
        | Access::Read
        | Access::Write
        | Access::WriteAttributes
        | Access::Delete => 0,
    };
    if reparse == Reparse::Open {
        options |= wdk::FILE_OPEN_REPARSE_POINT;
    }
    nt_create(dir, name.units(), access.mask(), wdk::FILE_OPEN, 0, options)
}

/// Opens `dir` again: each handle has its own access and its own place in a listing.
pub fn reopen_dir(dir: &File, access: Access) -> Result<File, Error> {
    let options = wdk::FILE_DIRECTORY_FILE;
    nt_create(dir, &[], access.mask(), wdk::FILE_OPEN, 0, options)
}

/// Creates `name` in `dir`; fails with [`Error::Exists`] when anything has that name.
pub fn create(dir: &File, name: &Name, new: New) -> Result<File, Error> {
    let (access, attributes, options) = match new {
        New::File => (
            Access::Write,
            win32::FILE_ATTRIBUTE_NORMAL,
            wdk::FILE_NON_DIRECTORY_FILE,
        ),
        New::Dir => (
            Access::Attributes,
            win32::FILE_ATTRIBUTE_NORMAL,
            wdk::FILE_DIRECTORY_FILE,
        ),
        New::HiddenDir => (
            Access::Attributes,
            win32::FILE_ATTRIBUTE_HIDDEN,
            wdk::FILE_DIRECTORY_FILE,
        ),
    };
    let options = options | wdk::FILE_OPEN_REPARSE_POINT;
    let created = nt_create(
        dir,
        name.units(),
        access.mask(),
        wdk::FILE_CREATE,
        attributes,
        options,
    );
    created.map_err(|error| match error {
        // An entry of the other kind is there.
        Error::NotADirectory => Error::Exists,
        Error::Other { status, .. } if status == STATUS_FILE_IS_A_DIRECTORY => Error::Exists,
        error => error,
    })
}

/// `options` with those that every open has.
fn all_options(options: u32) -> u32 {
    let mut options =
        options | wdk::FILE_SYNCHRONOUS_IO_NONALERT | wdk::FILE_OPEN_FOR_BACKUP_INTENT;
    // Windows refuses this for a directory, which has no content to recall. Wine does not.
    if options & wdk::FILE_DIRECTORY_FILE == 0 {
        options |= wdk::FILE_OPEN_NO_RECALL;
    }
    options
}

fn nt_create(
    dir: &File,
    name: &[u16],
    access: u32,
    disposition: u32,
    attributes: u32,
    options: u32,
) -> Result<File, Error> {
    let bytes = u16::try_from(size_of_val(name))
        .map_err(|_| Error::from_io(io::ErrorKind::InvalidFilename.into()))?;
    let object_name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let object = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: raw(dir),
        ObjectName: &object_name,
        // Case is ignored as Win32 programs do, except in directories marked case-sensitive.
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = INVALID_HANDLE_VALUE;
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: `object` points at `object_name`, which points at `name`; they, `handle` and `io`
    // live until the call returns, and it keeps none of them. `dir` is an open handle. The
    // kernel only reads the name, although its type is a mutable pointer.
    let status = unsafe {
        wdk::NtCreateFile(
            &mut handle,
            access,
            &object,
            &mut io,
            ptr::null(),
            attributes,
            SHARE_ALL,
            disposition,
            all_options(options),
            ptr::null(),
            0,
        )
    };
    check(status)?;
    // SAFETY: the call succeeded, so `handle` is a new, open handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Reads one fixed-size information block of an open file.
fn query<T: Default>(file: &File, class: win32::FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut info = T::default();
    // SAFETY: `info` is a writable buffer of exactly the size passed. The callers in this module
    // pass the plain C struct that Microsoft documents for `class`, for which any bytes are
    // valid.
    let ok = unsafe {
        win32::GetFileInformationByHandleEx(
            raw(file),
            class,
            ptr::from_mut(&mut info).cast(),
            size_of::<T>() as u32,
        )
    };
    if ok == 0 {
        return Err(status::last_error());
    }
    Ok(info)
}

/// The metadata of an open entry; of a link itself when it was opened with [`Reparse::Open`].
pub fn stat(file: &File) -> io::Result<Stat> {
    let basic: win32::FILE_BASIC_INFO = query(file, win32::FileBasicInfo)?;
    let standard: win32::FILE_STANDARD_INFO = query(file, win32::FileStandardInfo)?;
    let id: win32::FILE_ID_INFO = query(file, win32::FileIdInfo)?;
    let tag = if basic.FileAttributes & win32::FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        0
    } else {
        query::<win32::FILE_ATTRIBUTE_TAG_INFO>(file, win32::FileAttributeTagInfo)?.ReparseTag
    };
    Ok(Stat {
        traits: Traits::new(basic.FileAttributes, tag),
        size: standard.EndOfFile.unsigned_abs(),
        written_ns: unix_ns(basic.LastWriteTime),
        changed_ns: unix_ns(basic.ChangeTime),
        volume: id.VolumeSerialNumber,
        id: fold_id(id.FileId.Identifier),
    })
}

/// What kind of entry is open.
pub fn traits(file: &File) -> io::Result<Traits> {
    let info: win32::FILE_ATTRIBUTE_TAG_INFO = query(file, win32::FileAttributeTagInfo)?;
    Ok(Traits::new(info.FileAttributes, info.ReparseTag))
}

fn set<T>(file: &File, class: wdk::FILE_INFORMATION_CLASS, info: &T) -> Result<(), Error> {
    set_raw(file, class, ptr::from_ref(info).cast(), size_of::<T>())
}

fn set_raw(
    file: &File,
    class: wdk::FILE_INFORMATION_CLASS,
    info: *const c_void,
    len: usize,
) -> Result<(), Error> {
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: the callers in this module pass a pointer to `len` readable bytes laid out as
    // Microsoft documents for `class`; the call reads them before it returns.
    let status: NTSTATUS =
        unsafe { wdk::NtSetInformationFile(raw(file), &mut io, info, len as u32, class) };
    check(status)
}

/// Sets the last write time. Needs [`Access::WriteAttributes`]; attributes such as read-only
/// stay as they are.
pub fn set_written(file: &File, unix_ns: i64) -> Result<(), Error> {
    // Zero leaves a field unchanged.
    let info = win32::FILE_BASIC_INFO {
        LastWriteTime: ticks(unix_ns),
        ..Default::default()
    };
    set(file, wdk::FileBasicInformation, &info)
}

/// Gives the open entry the name `name` in `dir`. Needs [`Access::Delete`]. Without `replace`
/// it fails with [`Error::Exists`] when something else has that name; with it, a file there is
/// replaced, even a read-only one or one others have open for deletion.
pub fn rename(file: &File, dir: &File, name: &Name, replace: bool) -> Result<(), Error> {
    let flags = if replace {
        wdk::FILE_RENAME_REPLACE_IF_EXISTS
            | wdk::FILE_RENAME_POSIX_SEMANTICS
            | wdk::FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
    } else {
        0
    };
    let extended = wdk::FILE_RENAME_INFORMATION_0 { Flags: flags };
    match rename_with(file, dir, name, wdk::FileRenameInformationEx, extended) {
        // Filesystems without the extended form, such as older versions of ReFS.
        Err(error) if unsupported(&error) => {
            let plain = wdk::FILE_RENAME_INFORMATION_0 {
                Flags: u32::from(replace),
            };
            rename_with(file, dir, name, wdk::FileRenameInformation, plain)
        }
        result => result,
    }
}

fn rename_with(
    file: &File,
    dir: &File,
    name: &Name,
    class: wdk::FILE_INFORMATION_CLASS,
    how: wdk::FILE_RENAME_INFORMATION_0,
) -> Result<(), Error> {
    const NAME_AT: usize = offset_of!(wdk::FILE_RENAME_INFORMATION, FileName);
    let units = name.units();
    let name_bytes = size_of_val(units);
    let len = (NAME_AT + name_bytes).max(size_of::<wdk::FILE_RENAME_INFORMATION>());
    // `u64` elements give the buffer the alignment of the struct, which holds a handle.
    let mut buffer = vec![0u64; len.div_ceil(size_of::<u64>())];
    let start: *mut u8 = buffer.as_mut_ptr().cast();
    // SAFETY: the buffer is aligned for the struct and at least as long as the struct and as
    // the name at its offset, so both writes stay inside it; `units` is another allocation.
    unsafe {
        start
            .cast::<wdk::FILE_RENAME_INFORMATION>()
            .write(wdk::FILE_RENAME_INFORMATION {
                Anonymous: how,
                RootDirectory: raw(dir),
                FileNameLength: name_bytes as u32,
                FileName: [0],
            });
        ptr::copy_nonoverlapping(units.as_ptr().cast(), start.add(NAME_AT), name_bytes);
    }
    set_raw(file, class, start.cast(), len)
}

/// Deletes the open file, link or empty directory. Needs [`Access::Delete`]. The name is free
/// once this returns and `file` is closed, even while others have it open. A read-only entry
/// goes only with `read_only_too`.
pub fn delete(file: &File, read_only_too: bool) -> Result<(), Error> {
    let mut flags = wdk::FILE_DISPOSITION_DELETE | wdk::FILE_DISPOSITION_POSIX_SEMANTICS;
    if read_only_too {
        flags |= wdk::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
    }
    let extended = wdk::FILE_DISPOSITION_INFORMATION_EX { Flags: flags };
    match set(file, wdk::FileDispositionInformationEx, &extended) {
        // Filesystems without the extended form, such as older versions of ReFS.
        Err(error) if unsupported(&error) => {
            let plain = wdk::FILE_DISPOSITION_INFORMATION { DeleteFile: 1 };
            set(file, wdk::FileDispositionInformation, &plain)
        }
        result => result,
    }
}

/// The filesystem's name, such as `NTFS`.
pub fn filesystem_name(file: &File) -> Result<String, Error> {
    // Three `u32` fields, then the name.
    const NAME_AT: usize = 12;
    let mut buffer = [0u32; 64];
    query_volume(file, wdk::FileFsAttributeInformation, &mut buffer)?;
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    let end = NAME_AT + (buffer[2] as usize).min(bytes.len() - NAME_AT);
    Ok(String::from_utf16_lossy(&units_of(&bytes[NAME_AT..end])))
}

/// Whether the file is on another computer.
pub fn is_remote(file: &File) -> Result<bool, Error> {
    /// In `Characteristics`, the second field of `FILE_FS_DEVICE_INFORMATION`.
    const FILE_REMOTE_DEVICE: u32 = 0x10;
    let mut info = [0u32; 2];
    query_volume(file, wdk::FileFsDeviceInformation, &mut info)?;
    Ok(info[1] & FILE_REMOTE_DEVICE != 0)
}

fn query_volume(
    file: &File,
    class: wdk::FS_INFORMATION_CLASS,
    buffer: &mut [u32],
) -> Result<(), Error> {
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: `buffer` is writable for exactly the length passed, any bytes are valid in it, and
    // the structs of the classes used here need no more than its 4-byte alignment.
    let status = unsafe {
        wdk::NtQueryVolumeInformationFile(
            raw(file),
            &mut io,
            buffer.as_mut_ptr().cast(),
            size_of_val(buffer) as u32,
            class,
        )
    };
    check(status)
}

/// Makes cloud-only files visible as such to this process. Windows shows them as ordinary files
/// to some programs, which would then download everything they read. Returns false where the
/// system refused; Windows before version 1803 has no such setting and nothing to hide.
pub fn expose_placeholders() -> bool {
    const PHCM_EXPOSE_PLACEHOLDERS: i8 = 2;
    type AnyFunction = unsafe extern "system" fn() -> isize;
    type SetMode = unsafe extern "system" fn(i8) -> i8;
    // SAFETY: both names are constant, NUL-terminated strings, and ntdll is loaded in every
    // process for as long as it runs.
    let function = unsafe {
        let ntdll = GetModuleHandleW(windows_sys::core::w!("ntdll.dll"));
        GetProcAddress(
            ntdll,
            windows_sys::core::s!("RtlSetProcessPlaceholderCompatibilityMode"),
        )
    };
    let Some(function) = function else {
        return true;
    };
    // SAFETY: Microsoft documents this function as `CHAR (CHAR Mode)`.
    let set_mode = unsafe { std::mem::transmute::<AnyFunction, SetMode>(function) };
    // SAFETY: it takes and returns plain numbers.
    unsafe { set_mode(PHCM_EXPOSE_PLACEHOLDERS) >= 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_convert_both_ways() {
        for ns in [0, 1_700_000_000_123_456_700, -86_400_000_000_000] {
            assert_eq!(unix_ns(ticks(ns)), ns);
        }
        assert_eq!(unix_ns(ticks(199)), 100);
        assert_eq!(ticks(i64::MIN), UNIX_EPOCH_TICKS + i64::MIN.div_euclid(100));
        assert_eq!(unix_ns(i64::MAX), i64::MAX);
    }

    #[test]
    fn only_a_file_is_opened_without_a_recall() {
        let recalls = |options| all_options(options) & wdk::FILE_OPEN_NO_RECALL == 0;
        assert!(recalls(wdk::FILE_DIRECTORY_FILE));
        assert!(recalls(
            wdk::FILE_DIRECTORY_FILE | wdk::FILE_OPEN_REPARSE_POINT
        ));
        assert!(!recalls(wdk::FILE_NON_DIRECTORY_FILE));
        assert!(!recalls(wdk::FILE_OPEN_REPARSE_POINT));
    }

    #[test]
    fn an_ntfs_id_stays_exact() {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&0x0005_0000_0001_2345u64.to_le_bytes());
        assert_eq!(fold_id(id), 0x0005_0000_0001_2345);
        id[8] = 1;
        assert_ne!(fold_id(id), 0x0005_0000_0001_2345);
    }
}
