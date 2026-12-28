// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Who may open the key file and the state directory on Windows. `tests.rs` checks the same with
//! Unix modes.

use std::fs;
use std::path::Path;
use std::process::Command;

use syncroh_windows::security::{exposure, open_dir};

use super::*;
use crate::node::create_state_dir;

/// Lets everyone read `path`, by its well-known SID, which every language of Windows knows.
fn let_everyone_read(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-1-0:(R)"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_new_key_file_is_its_users_alone_and_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.key");
    let seed = Seed::from_bytes(&[7; 32]);
    write_key_file(&path, &seed).unwrap();
    assert_eq!(exposure(&fs::File::open(&path).unwrap()).unwrap(), None);
    assert_eq!(read_key_file(&path).unwrap().as_bytes(), seed.as_bytes());
    let error = write_key_file(&path, &seed).unwrap_err();
    assert!(matches!(error, KeyError::Exists { .. }), "{error:?}");
    let error = read_key_file(dir.path()).unwrap_err();
    assert!(
        matches!(error, KeyError::NotAFile { .. } | KeyError::Io { .. }),
        "{error:?}"
    );
}

#[test]
fn a_key_file_others_can_read_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.key");
    write_key_file(&path, &Seed::from_bytes(&[7; 32])).unwrap();
    let_everyone_read(&path);
    let error = read_key_file(&path).unwrap_err();
    assert!(matches!(error, KeyError::OpenToOthers { .. }), "{error:?}");
    assert!(error.to_string().contains("S-1-1-0"), "{error}");
}

#[test]
fn a_state_directory_others_can_read_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("a").join("state");
    create_state_dir(&state).unwrap();
    let exposed = || exposure(&open_dir(&state).unwrap()).unwrap();
    assert_eq!(exposed(), None);
    let_everyone_read(&state);
    assert!(exposed().is_some());
    create_state_dir(&state).unwrap();
    assert_eq!(exposed(), None);
}
