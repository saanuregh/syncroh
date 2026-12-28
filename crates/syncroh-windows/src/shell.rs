// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening a file as a double click does.

use std::io;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::text::{wide, wide_path};

/// Opens `file` with the program the user chose for its type. It returns once that program was
/// asked to open it.
pub fn open(file: &Path) -> io::Result<()> {
    let (verb, file) = (wide("open")?, wide_path(file)?);
    // The programs behind some file types are COM objects, so the shell's documentation asks for
    // this first. It fails where the thread uses COM another way, which is no obstacle.
    // SAFETY: the reserved argument must be null; a success is undone below on this thread.
    let com = unsafe {
        CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    // SAFETY: both strings are NUL-terminated and outlive the call; the rest may be null.
    let answer = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    let error = io::Error::last_os_error();
    if com >= 0 {
        // SAFETY: `CoInitializeEx` succeeded on this thread, and nothing uses COM after it.
        unsafe { CoUninitialize() };
    }
    // For compatibility with 16-bit Windows the answer is a number, and above 32 it means success.
    if answer as isize <= 32 {
        return Err(error);
    }
    Ok(())
}
