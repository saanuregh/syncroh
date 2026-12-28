// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Console input without echo.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    GetConsoleMode, ReadConsoleW, SetConsoleMode,
};

use crate::security::check;

/// How the console on stdin treats what is typed. Every program in the console shares it, so
/// whoever changes it must put it back.
#[derive(Clone, Copy, Debug)]
pub struct InputMode(CONSOLE_MODE);

impl InputMode {
    /// The mode now. Fails when stdin is not a console, such as in a terminal that connects
    /// programs through pipes (Git Bash's own window does).
    pub fn current() -> io::Result<InputMode> {
        mode(io::stdin().as_raw_handle()).map(InputMode)
    }

    /// This mode, but each key is read as it is pressed and is not shown, and Ctrl-C is read as
    /// the character 3 instead of ending the program. Ctrl-Break still ends it.
    pub fn hidden(self) -> InputMode {
        InputMode(
            self.0
                & !(ENABLE_ECHO_INPUT
                    | ENABLE_LINE_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_VIRTUAL_TERMINAL_INPUT),
        )
    }

    /// Makes this the mode of the console on stdin.
    pub fn set(self) -> io::Result<()> {
        // SAFETY: the call takes a handle and a number, and refuses a handle that is no console.
        check(unsafe { SetConsoleMode(io::stdin().as_raw_handle(), self.0) })
    }
}

/// The next UTF-16 unit typed into the console on stdin; `None` when the console closed.
pub fn read_unit() -> io::Result<Option<u16>> {
    let (mut unit, mut read) = (0u16, 0);
    // SAFETY: there is room for the one unit asked for, and `read` is writable.
    check(unsafe {
        ReadConsoleW(
            io::stdin().as_raw_handle(),
            (&raw mut unit).cast(),
            1,
            &mut read,
            ptr::null(),
        )
    })?;
    Ok((read == 1).then_some(unit))
}

/// Makes the console on stdout act on escape codes, such as the one that clears the screen,
/// instead of printing them. Windows Terminal always does; the older console window needs this.
pub fn enable_escape_codes() -> io::Result<()> {
    let handle = io::stdout().as_raw_handle();
    let wanted = mode(handle)? | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    // SAFETY: the call takes a handle and a number, and refuses a handle that is no console.
    check(unsafe { SetConsoleMode(handle, wanted) })
}

fn mode(handle: HANDLE) -> io::Result<CONSOLE_MODE> {
    let mut mode = 0;
    // SAFETY: `mode` is writable, and the call refuses a handle that is no console.
    check(unsafe { GetConsoleMode(handle, &mut mode) })?;
    Ok(mode)
}
