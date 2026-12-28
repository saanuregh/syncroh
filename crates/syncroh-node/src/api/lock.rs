// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The state-directory lock, which keeps a second daemon, or `syncroh init`, off a directory in
//! use.

use std::fs::{self, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use super::LOCK_FILE_NAME;

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("{path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("another syncroh process is using the state directory {0}")]
    StateDirInUse(PathBuf),
}

/// An exclusive lock on the state directory's `daemon.lock`, held by `syncroh run` and by
/// `syncroh init` while they use the directory. The kernel drops it when the process exits,
/// so a crash never leaves it held.
#[derive(Debug)]
pub struct StateLock {
    _file: fs::File,
}

/// Takes the state directory's lock without waiting. The directory must exist.
pub fn lock_state_dir(state_dir: &Path) -> Result<StateLock, LockError> {
    let path = state_dir.join(LOCK_FILE_NAME);
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // On Linux and macOS `try_lock` is `flock(2)`, which daemons of earlier versions also hold.
    let locked = options.open(&path).and_then(|file| match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    });
    match locked {
        Ok(Some(file)) => Ok(StateLock { _file: file }),
        Ok(None) => Err(LockError::StateDirInUse(state_dir.to_owned())),
        Err(source) => Err(LockError::Io { path, source }),
    }
}
