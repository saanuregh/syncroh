// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Named events: how one program of a login session tells another one something.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
};

use crate::text::wide;

pub struct Event(OwnedHandle);

impl Event {
    /// The event `name` of this login session, made now unless it exists.
    pub fn create(name: &str) -> io::Result<Event> {
        let name = wide(format!(r"Local\{name}"))?;
        // SAFETY: the name is NUL-terminated; without attributes only this user may use the event.
        let handle = unsafe { CreateEventW(ptr::null(), 0, 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle was just made, and nothing else owns it.
        Ok(Event(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    /// Waits until someone calls [`signal`]; one call ends one wait.
    pub fn wait(&self) -> io::Result<()> {
        // SAFETY: the handle is open for as long as `self` lives.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), INFINITE) } {
            WAIT_OBJECT_0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Signals the event `name` of this login session; false when no program has made it.
pub fn signal(name: &str) -> io::Result<bool> {
    let name = wide(format!(r"Local\{name}"))?;
    // SAFETY: the name is NUL-terminated.
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(code) if code == ERROR_FILE_NOT_FOUND as i32 => Ok(false),
            _ => Err(error),
        };
    }
    // SAFETY: the handle was just made, and nothing else owns it.
    let event = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: the handle is open and was opened for this.
    match unsafe { SetEvent(event.as_raw_handle()) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_ends_one_wait_and_reaches_nobody_without_the_event() {
        let name = format!("syncroh-event-test-{}", std::process::id());
        assert!(!signal(&name).unwrap());
        let event = Event::create(&name).unwrap();
        assert!(signal(&name).unwrap());
        event.wait().unwrap();
        drop(event);
        assert!(!signal(&name).unwrap());
    }
}
