// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The state directory: the config, index store and device keys a node opens at start.

use std::sync::Arc;

use super::{NodeError, STORE_FILE_NAME};
use crate::config::{Config, ConfigFile};
use crate::keys;
use crate::store::Store;

pub(super) fn open_state(
    config_file: &ConfigFile,
    state_dir: &std::path::Path,
    keychain: &keys::Keychain,
) -> Result<(Config, Arc<Store>, keys::DeviceKeys), NodeError> {
    let config = config_file.load()?;
    create_state_dir(state_dir)?;
    let store = Arc::new(Store::open(state_dir.join(STORE_FILE_NAME))?);
    let keys = keys::load(state_dir, &config.device, &store, keychain)?;
    Ok((config, store, keys))
}

/// Creates the state directory with mode 0700 (on Windows, for this user and SYSTEM), or checks an
/// existing one (see `check_state_dir`). [`Node::start`] does this too; `syncroh init` needs it
/// before a node runs.
pub fn create_state_dir(path: &std::path::Path) -> Result<(), NodeError> {
    let error = |source| NodeError::StateDir {
        path: path.to_owned(),
        source,
    };
    crate::files::create_dir_owner_only(path).map_err(error)?;
    check_state_dir(path)
}

/// The state directory holds the index and, with the file backend, the device key: it must
/// belong to this user. One open to group or others (as systemd's default `StateDirectory`
/// mode 0755 is) is tightened to 0700.
#[cfg(unix)]
fn check_state_dir(path: &std::path::Path) -> Result<(), NodeError> {
    use std::os::unix::fs::PermissionsExt;
    let error = |source| NodeError::StateDir {
        path: path.to_owned(),
        source,
    };
    let meta = std::fs::metadata(path).map_err(error)?;
    let (uid, mode) = crate::files::owner_and_mode(&meta);
    if uid != crate::files::effective_uid() {
        return Err(NodeError::StateDirOwner {
            path: path.to_owned(),
            uid,
        });
    }
    if mode & 0o077 != 0 {
        tracing::info!(path = %path.display(), mode = format!("{mode:o}"), "tightening the state directory to 0700");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7700))
            .map_err(error)?;
    }
    Ok(())
}

/// The state directory must belong to this user, SYSTEM or Administrators. One that lets in
/// anyone else is tightened, with everything in it that takes its access over from it.
#[cfg(windows)]
fn check_state_dir(path: &std::path::Path) -> Result<(), NodeError> {
    use syncroh_windows::security::{Exposure, exposure, open_dir, restrict_dir};
    let error = |source| NodeError::StateDir {
        path: path.to_owned(),
        source,
    };
    let dir = open_dir(path).map_err(error)?;
    match exposure(&dir).map_err(error)? {
        None => Ok(()),
        Some(Exposure::Owner(uid)) => Err(NodeError::StateDirOwner {
            path: path.to_owned(),
            uid,
        }),
        Some(Exposure::Access(user)) => {
            tracing::info!(path = %path.display(), %user, "closing the state directory to other users");
            restrict_dir(path).map_err(error)
        }
    }
}
