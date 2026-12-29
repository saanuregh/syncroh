// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Values in the current user's part of the registry, `HKEY_CURRENT_USER`. A `key` is the path
//! below it.

use std::io;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_BINARY, REG_EXPAND_SZ, REG_ROUTINE_FLAGS, REG_SZ, REG_VALUE_TYPE,
    RRF_NOEXPAND, RRF_RT_ANY, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
};

use crate::text::wide;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `REG_SZ`, or `REG_EXPAND_SZ` with its variables as they are written.
    Text(String),
    Binary(Vec<u8>),
    /// A type syncroh never writes.
    Other,
}

/// `None` when there is no such value.
pub fn read(key: &str, name: &str) -> io::Result<Option<Value>> {
    let (key, name) = (wide(key)?, wide(name)?);
    let mut data: Vec<u8> = Vec::new();
    loop {
        let mut kind: REG_VALUE_TYPE = 0;
        let mut size = u32::try_from(data.len()).map_err(io::Error::other)?;
        let flags: REG_ROUTINE_FLAGS = RRF_RT_ANY | RRF_NOEXPAND;
        // SAFETY: both strings are NUL-terminated, and `size` is the length of the buffer.
        let answer = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                flags,
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        let size = size as usize;
        match answer {
            ERROR_FILE_NOT_FOUND => return Ok(None),
            ERROR_SUCCESS if size <= data.len() => {
                data.truncate(size);
                return Ok(Some(value(kind, data)));
            }
            // Asks again with room for the value, which may have grown since.
            ERROR_SUCCESS | ERROR_MORE_DATA => data = vec![0; size.max(data.len() + 1)],
            error => return Err(failure(error)),
        }
    }
}

fn value(kind: REG_VALUE_TYPE, data: Vec<u8>) -> Value {
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .take_while(|unit| *unit != 0)
                .collect();
            Value::Text(String::from_utf16_lossy(&units))
        }
        REG_BINARY => Value::Binary(data),
        _ => Value::Other,
    }
}

/// Writes a `REG_SZ` value, and makes the key when it is missing.
pub fn write_text(key: &str, name: &str, text: &str) -> io::Result<()> {
    let (key, name, text) = (wide(key)?, wide(name)?, wide(text)?);
    let size = u32::try_from(text.len() * 2).map_err(io::Error::other)?;
    // SAFETY: all three are NUL-terminated, and `size` is the length of `text` in bytes.
    done(unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            REG_SZ,
            text.as_ptr().cast(),
            size,
        )
    })
}

/// Deletes the value; one that is not there is fine.
pub fn delete(key: &str, name: &str) -> io::Result<()> {
    let (key, name) = (wide(key)?, wide(name)?);
    // SAFETY: both strings are NUL-terminated.
    match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        answer => done(answer),
    }
}

fn done(answer: WIN32_ERROR) -> io::Result<()> {
    match answer {
        ERROR_SUCCESS => Ok(()),
        error => Err(failure(error)),
    }
}

/// These functions return their error instead of setting the thread's last one.
fn failure(error: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}
