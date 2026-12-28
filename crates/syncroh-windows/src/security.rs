// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The current user, and files and directories only that user can open.
//!
//! What syncroh creates gets a protected access list, which takes nothing over from the parent
//! directory, and names the user as its owner: a program started as administrator would otherwise
//! give its files to the Administrators group.
//!
//! - Files let in the user alone.
//! - Directories let in the user and SYSTEM, and pass both on to what is created inside. SYSTEM
//!   can take over any file anyway, so leaving it out would protect nothing and would only break
//!   services that work on whole directories, such as backups.
//!
//! What syncroh finds may also let in the Administrators group: every file in a user's profile
//! does, and an administrator can take over any file, as root can on Unix.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_ACE_TYPE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::text::{from_wide, wide, wide_path};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// Stands for the owner, whose identity is checked on its own.
const OWNER_RIGHTS: &str = "S-1-3-4";
/// Stands for whoever creates something inside a directory, who becomes its owner.
const CREATOR_OWNER: &str = "S-1-3-0";
const EVERYONE: &str = "S-1-1-0";

/// A user or group, as `S-1-5-...`. Two are equal exactly when the accounts are the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid(String);

impl Sid {
    /// The user this process runs as; the same with and without administrator rights.
    pub fn current_user() -> io::Result<Sid> {
        let mut token = ptr::null_mut();
        // SAFETY: the pseudo handle of this process needs no closing, and `token` is writable.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        // SAFETY: the call above succeeded, so `token` is an open handle nobody else owns.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        // `TOKEN_USER` and the SID it points to; a SID is at most 68 bytes. `u64` aligns it.
        let mut buffer = [0u64; 32];
        let mut len = 0;
        // SAFETY: the buffer is writable for the size given with it.
        check(unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                &mut len,
            )
        })?;
        // SAFETY: the call above filled the buffer, which is aligned for it, with a `TOKEN_USER`
        // whose SID lies in the same buffer.
        unsafe { Sid::read((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
    }

    /// # Safety
    ///
    /// `sid` must point at a valid SID.
    unsafe fn read(sid: PSID) -> io::Result<Sid> {
        let mut text = ptr::null_mut();
        // SAFETY: the caller promises a valid SID, and `text` is writable.
        check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
        let text = LocalMemory(text.cast());
        // SAFETY: the call above succeeded, so this is a NUL-terminated string.
        Ok(Sid(unsafe { from_wide(text.0.cast()) }))
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why something is not this user's alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exposure {
    /// It belongs to this other account, which may change who has access.
    Owner(Sid),
    /// This other account may open it, or something that gets created in it.
    Access(Sid),
}

/// Creates `path` for reading and writing, for this user alone; fails when it exists.
pub fn create_file(path: &Path) -> io::Result<File> {
    let name = wide_path(path)?;
    let user = Sid::current_user()?;
    let descriptor = Descriptor::parse(&format!("O:{user}D:P(A;;FA;;;{user})"))?;
    // SAFETY: the name is NUL-terminated, and it and the attributes outlive the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &descriptor.attributes(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open file handle nobody else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Creates `path` and every missing directory above it, for this user and SYSTEM. One that
/// exists stays as it is; see [`exposure`].
pub fn create_dir_all(path: &Path) -> io::Result<()> {
    let user = Sid::current_user()?;
    let descriptor = Descriptor::parse(&directory_sddl(&user))?;
    create_dirs(&std::path::absolute(path)?, &descriptor)
}

fn create_dirs(path: &Path, descriptor: &Descriptor) -> io::Result<()> {
    let error = match create_dir(path, descriptor) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => match path.parent() {
            Some(parent) => {
                create_dirs(parent, descriptor)?;
                match create_dir(path, descriptor) {
                    Ok(()) => return Ok(()),
                    Err(error) => error,
                }
            }
            None => error,
        },
        Err(error) => error,
        Ok(()) => return Ok(()),
    };
    if path.is_dir() { Ok(()) } else { Err(error) }
}

fn create_dir(path: &Path, descriptor: &Descriptor) -> io::Result<()> {
    let name = wide_path(path)?;
    // SAFETY: the name is NUL-terminated, and it and the attributes outlive the call.
    check(unsafe { CreateDirectoryW(name.as_ptr(), &descriptor.attributes()) })
}

/// Opens a directory only to look at its owner and access list.
pub fn open_dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Replaces the access list of the directory `path`, and what its contents took over from it,
/// with the one [`create_dir_all`] gives. The owner stays.
pub fn restrict_dir(path: &Path) -> io::Result<()> {
    let name = wide_path(path)?;
    let descriptor = Descriptor::parse(&directory_sddl(&Sid::current_user()?))?;
    let list = descriptor.access_list()?;
    // SAFETY: the name is NUL-terminated, the list lies in `descriptor`, and both outlive the
    // call; the owner and the groups are not set, so they may be null.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            list,
            ptr::null(),
        )
    };
    status_result(status)
}

/// Whether anyone but this user, SYSTEM and administrators owns an open file or directory or may
/// open it. The handle needs `READ_CONTROL`, which reading includes.
pub fn exposure(object: &impl AsHandle) -> io::Result<Option<Exposure>> {
    let user = Sid::current_user()?;
    let descriptor = Descriptor::of(
        object,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
    )?;
    let owner = descriptor.owner()?;
    if owner != user && ![SYSTEM, ADMINISTRATORS].contains(&owner.0.as_str()) {
        return Ok(Some(Exposure::Owner(owner)));
    }
    let trusted = |sid: &Sid| {
        *sid == user
            || [SYSTEM, ADMINISTRATORS, OWNER_RIGHTS, CREATOR_OWNER].contains(&sid.0.as_str())
    };
    let list = descriptor.access_list()?;
    if list.is_null() {
        // No list at all lets everyone in, unlike an empty one.
        return Ok(Some(Exposure::Access(Sid(EVERYONE.to_owned()))));
    }
    // SAFETY: a list that is not null is a valid one inside `descriptor`.
    let count = unsafe { (*list).AceCount };
    for index in 0..u32::from(count) {
        let mut entry = ptr::null_mut();
        // SAFETY: the list is valid and has an entry at `index`; `entry` is writable.
        check(unsafe { GetAce(list, index, &mut entry) })?;
        // SAFETY: every entry starts with this header.
        let header = unsafe { *entry.cast::<ACE_HEADER>() };
        match u32::from(header.AceType) {
            ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_CALLBACK_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {}
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("access list entries of type {other} are not understood"),
                ));
            }
        }
        // SAFETY: entries of both types start like this one, with the SID in place of
        // `SidStart`.
        let sid = unsafe {
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            if (*entry).Mask == 0 {
                continue;
            }
            Sid::read((&raw mut (*entry).SidStart).cast())?
        };
        if !trusted(&sid) {
            return Ok(Some(Exposure::Access(sid)));
        }
    }
    Ok(None)
}

/// The owner of an open pipe.
pub(crate) fn pipe_owner(pipe: &impl AsHandle) -> io::Result<Sid> {
    Descriptor::of(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)?.owner()
}

/// `OICI`: files and directories created inside take the entries over.
fn directory_sddl(user: &Sid) -> String {
    format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)")
}

/// A security descriptor: an owner and an access list.
pub(crate) struct Descriptor(LocalMemory);

impl Descriptor {
    /// Reads the text form (SDDL).
    pub(crate) fn parse(sddl: &str) -> io::Result<Descriptor> {
        let sddl = wide(sddl)?;
        let mut descriptor = ptr::null_mut();
        // SAFETY: the text is NUL-terminated, `descriptor` is writable, and the size may be left
        // out.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        })?;
        Ok(Descriptor(LocalMemory(descriptor)))
    }

    fn of(object: &impl AsHandle, kind: SE_OBJECT_TYPE, parts: u32) -> io::Result<Descriptor> {
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the handle is open while `object` is borrowed, `descriptor` is writable, and
        // the pointers into it may be left out.
        let status = unsafe {
            GetSecurityInfo(
                object.as_handle().as_raw_handle(),
                kind,
                parts,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        status_result(status)?;
        Ok(Descriptor(LocalMemory(descriptor)))
    }

    /// For a call that creates something; valid only while this descriptor lives.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }

    fn owner(&self) -> io::Result<Sid> {
        let (mut sid, mut defaulted) = (ptr::null_mut(), 0);
        // SAFETY: the descriptor is valid while `self` lives, and the rest is writable.
        check(unsafe { GetSecurityDescriptorOwner(self.0.0, &mut sid, &mut defaulted) })?;
        if sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the security descriptor names no owner",
            ));
        }
        // SAFETY: a SID that is not null is a valid one inside the descriptor.
        unsafe { Sid::read(sid) }
    }

    /// The access list inside this descriptor; null when there is none, which lets everyone in.
    fn access_list(&self) -> io::Result<*mut ACL> {
        let (mut present, mut list, mut defaulted) = (0, ptr::null_mut(), 0);
        // SAFETY: the descriptor is valid while `self` lives, and the rest is writable.
        check(unsafe {
            GetSecurityDescriptorDacl(self.0.0, &mut present, &mut list, &mut defaulted)
        })?;
        Ok(if present == 0 { ptr::null_mut() } else { list })
    }
}

/// Memory the system allocated for us with `LocalAlloc`.
struct LocalMemory(*mut core::ffi::c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: only results of calls that say to free them with `LocalFree` are put in here,
        // and nothing else frees them.
        unsafe { LocalFree(self.0) };
    }
}

/// The error of a call that answers `FALSE` when it fails.
pub(crate) fn check(answer: i32) -> io::Result<()> {
    if answer == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The error of a call that answers with an error code.
fn status_result(status: u32) -> io::Result<()> {
    match status {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};

    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;

    use super::*;

    /// The owner and access list as text.
    fn sddl(descriptor: &Descriptor) -> String {
        let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut text = ptr::null_mut();
        // SAFETY: the descriptor is valid, `text` is writable, and the length may be left out.
        check(unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor.0.0,
                SDDL_REVISION_1,
                parts,
                &mut text,
                ptr::null_mut(),
            )
        })
        .unwrap();
        let text = LocalMemory(text.cast());
        // SAFETY: the call above succeeded, so this is a NUL-terminated string.
        unsafe { from_wide(text.0.cast()) }
    }

    /// A new file with the access list `entries`.
    fn file_with(path: &Path, entries: &str) -> File {
        let user = Sid::current_user().unwrap();
        let descriptor = Descriptor::parse(&format!("O:{user}D:P{entries}")).unwrap();
        let name = wide_path(path).unwrap();
        // SAFETY: the name is NUL-terminated, and it and the attributes outlive the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ,
                &descriptor.attributes(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        assert_ne!(
            handle,
            INVALID_HANDLE_VALUE,
            "{}",
            io::Error::last_os_error()
        );
        // SAFETY: the call succeeded, so this is an open file handle nobody else owns.
        unsafe { File::from_raw_handle(handle) }
    }

    #[test]
    fn a_created_file_lets_in_its_user_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let user = Sid::current_user().unwrap();
        assert!(user.0.starts_with("S-1-5-"), "{user}");

        let mut file = create_file(&path).unwrap();
        file.write_all(b"hello").unwrap();
        let expected = Descriptor::parse(&format!("O:{user}D:P(A;;FA;;;{user})")).unwrap();
        let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let found = Descriptor::of(&file, SE_FILE_OBJECT, parts).unwrap();
        assert_eq!(sddl(&found), sddl(&expected));
        assert_eq!(exposure(&file).unwrap(), None);
        drop(file);
        let mut text = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "hello");
        assert_eq!(
            create_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn access_for_anyone_else_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let user = Sid::current_user().unwrap();
        let mine = format!("(A;;FA;;;{user})");
        let everyone = Some(Exposure::Access(Sid(EVERYONE.to_owned())));
        let users = Some(Exposure::Access(Sid("S-1-5-32-545".to_owned())));
        for (name, entries, expected) in [
            ("system", format!("{mine}(A;;FA;;;SY)(A;;FA;;;BA)"), None),
            ("denied", format!("(D;;FW;;;WD){mine}"), None),
            ("read", format!("{mine}(A;;FR;;;WD)"), everyone),
            ("users", format!("{mine}(A;;FW;;;BU)"), users),
        ] {
            let file = file_with(&dir.path().join(name), &entries);
            assert_eq!(exposure(&file).unwrap(), expected, "{name}");
        }
    }

    #[test]
    fn a_created_directory_passes_its_access_on_and_an_open_one_is_restricted() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("a").join("state");
        create_dir_all(&state).unwrap();
        create_dir_all(&state).unwrap();
        for made in [&state, state.parent().unwrap()] {
            assert_eq!(exposure(&open_dir(made).unwrap()).unwrap(), None);
        }
        let inside = File::create_new(state.join("index")).unwrap();
        assert_eq!(exposure(&inside).unwrap(), None);
        drop(inside);

        // Stands for a directory made in a place other users can read.
        let open = dir.path().join("open");
        let user = Sid::current_user().unwrap();
        let loose =
            Descriptor::parse(&format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FR;;;WD)")).unwrap();
        create_dir(&open, &loose).unwrap();
        fs::write(open.join("index"), "x").unwrap();
        let exposed = |path: &Path| exposure(&File::open(path).unwrap()).unwrap();
        assert!(exposure(&open_dir(&open).unwrap()).unwrap().is_some());
        assert!(exposed(&open.join("index")).is_some());
        restrict_dir(&open).unwrap();
        assert_eq!(exposure(&open_dir(&open).unwrap()).unwrap(), None);
        assert_eq!(exposed(&open.join("index")), None);
        assert_eq!(fs::read(open.join("index")).unwrap(), b"x");
    }

    #[test]
    fn long_paths_work() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("d".repeat(120)).join("e".repeat(120));
        create_dir_all(&deep).unwrap();
        let file = create_file(&deep.join("key")).unwrap();
        assert_eq!(exposure(&file).unwrap(), None);
    }

    #[test]
    fn a_file_in_the_way_of_a_directory_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, "").unwrap();
        create_dir_all(&path).unwrap_err();
    }
}
