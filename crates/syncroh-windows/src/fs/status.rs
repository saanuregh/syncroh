// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! From NT status codes to errors. Only the codes that say so become [`Error::NotFound`].

use std::io;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    NTSTATUS, RtlNtStatusToDosError, STATUS_DELETE_PENDING, STATUS_DIRECTORY_NOT_EMPTY,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER,
    STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
};

#[derive(Debug)]
pub enum Error {
    /// Nothing has this name.
    NotFound,
    Exists,
    NotADirectory,
    NotEmpty,
    /// Any other failure; `source` never has the kind [`io::ErrorKind::NotFound`].
    Other {
        status: NTSTATUS,
        source: io::Error,
    },
}

impl Error {
    pub(super) fn from_io(source: io::Error) -> Error {
        Error::Other { status: 0, source }
    }

    /// Whether another program, such as a virus scanner, may be the cause, so trying again can
    /// help. Windows also answers "access denied" for this, as when a directory to rename has
    /// open files in it.
    pub fn is_busy(&self) -> bool {
        let Error::Other { source, .. } = self else {
            return false;
        };
        in_use(source) || source.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
    }
}

/// Whether the error says that another program has the file open or is deleting it.
pub fn in_use(error: &io::Error) -> bool {
    const IN_USE: [u32; 3] = [
        ERROR_SHARING_VIOLATION,
        ERROR_LOCK_VIOLATION,
        ERROR_DELETE_PENDING,
    ];
    error
        .raw_os_error()
        .is_some_and(|code| IN_USE.contains(&code.cast_unsigned()))
}

pub(super) fn check(status: NTSTATUS) -> Result<(), Error> {
    if status >= 0 {
        return Ok(());
    }
    Err(match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE => {
            Error::NotFound
        }
        STATUS_OBJECT_NAME_COLLISION => Error::Exists,
        STATUS_NOT_A_DIRECTORY => Error::NotADirectory,
        STATUS_DIRECTORY_NOT_EMPTY => Error::NotEmpty,
        // The usual translation is "access denied", which hides that this passes.
        STATUS_DELETE_PENDING => Error::Other {
            status,
            source: io::Error::from_raw_os_error(ERROR_DELETE_PENDING.cast_signed()),
        },
        status => {
            // SAFETY: a pure lookup from one number to another.
            let code = unsafe { RtlNtStatusToDosError(status) };
            let source = io::Error::from_raw_os_error(code.cast_signed());
            Error::Other {
                status,
                source: not_missing(source, status),
            }
        }
    })
}

/// Keeps a failure that Win32 calls "file not found", as it does for a missing device, from
/// being taken for a missing file.
fn not_missing(source: io::Error, status: NTSTATUS) -> io::Error {
    if source.kind() != io::ErrorKind::NotFound {
        return source;
    }
    io::Error::other(format!("{source} (NT status {status:#010x})"))
}

/// The last Win32 error of a call on an open file, which cannot be missing.
pub(super) fn last_error() -> io::Error {
    let source = io::Error::last_os_error();
    if source.kind() != io::ErrorKind::NotFound {
        return source;
    }
    io::Error::other(source.to_string())
}

/// Whether the filesystem does not know the request, as opposed to refusing it.
pub(super) fn unsupported(error: &Error) -> bool {
    matches!(
        error,
        Error::Other {
            status: STATUS_INVALID_INFO_CLASS
                | STATUS_INVALID_PARAMETER
                | STATUS_INVALID_DEVICE_REQUEST
                | STATUS_NOT_IMPLEMENTED
                | STATUS_NOT_SUPPORTED,
            ..
        }
    )
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::{STATUS_NO_SUCH_DEVICE, STATUS_SHARING_VIOLATION};

    use super::*;

    #[test]
    fn only_a_missing_name_is_not_found() {
        assert!(matches!(
            check(STATUS_OBJECT_NAME_NOT_FOUND),
            Err(Error::NotFound)
        ));
        // Win32 calls this "file not found".
        let Err(Error::Other { source, .. }) = check(STATUS_NO_SUCH_DEVICE) else {
            panic!("a missing device is not a missing file");
        };
        assert_ne!(source.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn busy_errors_are_told_apart() {
        for status in [STATUS_SHARING_VIOLATION, STATUS_DELETE_PENDING] {
            let error = check(status).unwrap_err();
            assert!(error.is_busy(), "{error:?}");
            let Error::Other { source, .. } = error else {
                panic!("{error:?}");
            };
            assert!(in_use(&source));
        }
        assert!(!check(STATUS_OBJECT_NAME_COLLISION).unwrap_err().is_busy());
    }
}
