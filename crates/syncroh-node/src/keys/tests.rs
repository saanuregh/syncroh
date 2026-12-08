// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Key file checks and the backend rules of the device record.

use super::*;
use std::os::unix::fs::PermissionsExt;

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A key file as systemd's `LoadCredential=` makes it: mode 0440 in the credentials
/// directory. It is accepted there and nowhere else, and only while the directory is closed
/// to writers other than its owner.
#[test]
fn systemd_credentials_may_be_group_readable() {
    let dir = tempfile::TempDir::new().unwrap();
    let credentials = dir.path().join("credentials");
    fs::create_dir(&credentials).unwrap();
    let seed = Seed::from_bytes(&[5; 32]);
    let key = credentials.join("device-key");
    write_key_file(&key, &seed).unwrap();
    chmod(&key, 0o440);
    chmod(&credentials, 0o500);

    let read = read_key_file_with(&key, Some(&credentials)).unwrap();
    assert_eq!(read.as_bytes(), seed.as_bytes());

    let error = read_key_file_with(&key, None).err().unwrap();
    assert!(
        matches!(error, KeyError::LoosePermissions { mode: 0o440, .. }),
        "{error:?}"
    );
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let error = read_key_file_with(&key, Some(&elsewhere)).err().unwrap();
    assert!(
        matches!(error, KeyError::LoosePermissions { .. }),
        "{error:?}"
    );

    // A symlink from outside that resolves into the directory is the credential itself.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    assert!(read_key_file_with(&link, Some(&credentials)).is_ok());

    chmod(&credentials, 0o770);
    let error = read_key_file_with(&key, Some(&credentials)).err().unwrap();
    assert!(
        matches!(error, KeyError::CredentialRefused { .. }),
        "{error:?}"
    );
    chmod(&credentials, 0o700);

    chmod(&key, 0o444);
    let error = read_key_file_with(&key, Some(&credentials)).err().unwrap();
    assert!(
        matches!(error, KeyError::CredentialRefused { .. }),
        "{error:?}"
    );
    chmod(&key, 0o460);
    let error = read_key_file_with(&key, Some(&credentials)).err().unwrap();
    assert!(
        matches!(error, KeyError::CredentialRefused { .. }),
        "{error:?}"
    );
}

fn key(dir: &Path, name: &str, byte: u8) -> PathBuf {
    let path = dir.join(name);
    write_key_file(&path, &Seed::from_bytes(&[byte; 32])).unwrap();
    path
}

fn recorded_backend(store: &Store) -> KeyBackend {
    store
        .device_record::<DeviceRecord>()
        .unwrap()
        .unwrap()
        .backend
}

/// Moving an existing key into the TPM (decision 17): the sealed copy of the same key is
/// accepted, and its backend recorded once the node is ready, after which the plain file is a
/// backend switch.
#[test]
fn key_file_moves_to_tpm_with_the_same_key() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let plain = key(dir.path(), "plain.key", 7);
    let before = load_path(KeyBackend::KeyFile, &plain, &store).unwrap();
    let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 7);

    let after = load_path(KeyBackend::Tpm, &sealed, &store).unwrap();
    assert_eq!(after.backend(), KeyBackend::Tpm);
    assert_eq!(after.fingerprint().unwrap(), before.fingerprint().unwrap());
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
    confirm_backend(&store, after.backend(), after.fingerprint().unwrap()).unwrap();
    assert_eq!(recorded_backend(&store), KeyBackend::Tpm);
    confirm_backend(&store, after.backend(), after.fingerprint().unwrap()).unwrap();
    assert!(load_path(KeyBackend::Tpm, &sealed, &store).is_ok());

    let error = load_path(KeyBackend::KeyFile, &plain, &store).unwrap_err();
    assert!(
        matches!(
            error,
            KeyError::BackendChanged {
                recorded: KeyBackend::Tpm,
                configured: KeyBackend::KeyFile
            }
        ),
        "{error:?}"
    );
}

#[test]
fn tpm_with_another_key_is_refused() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let plain = key(dir.path(), "plain.key", 7);
    load_path(KeyBackend::KeyFile, &plain, &store).unwrap();
    let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 8);

    let error = load_path(KeyBackend::Tpm, &sealed, &store).unwrap_err();
    assert!(matches!(error, KeyError::WrongKey { .. }), "{error:?}");
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
}

/// Only a key file moves to the TPM; the state directory's own key does not.
#[test]
fn state_directory_key_does_not_move_to_tpm() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let created = load_path(KeyBackend::File, &dir.path().join(KEY_FILE_NAME), &store).unwrap();
    let sealed = dir.path().join(TPM_CREDENTIAL_NAME);
    write_key_file(&sealed, &created.seed).unwrap();

    let error = load_path(KeyBackend::Tpm, &sealed, &store).unwrap_err();
    assert!(
        matches!(
            error,
            KeyError::BackendChanged {
                recorded: KeyBackend::File,
                configured: KeyBackend::Tpm
            }
        ),
        "{error:?}"
    );
    assert_eq!(recorded_backend(&store), KeyBackend::File);
}

/// A missing sealed key is a hard error naming the sealing unit, never a new key.
#[test]
fn missing_tpm_credential_names_the_sealing_unit() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let sealed = dir.path().join(TPM_CREDENTIAL_NAME);

    let error = load_path(KeyBackend::Tpm, &sealed, &store).unwrap_err();
    let text = error.to_string();
    assert!(
        matches!(error, KeyError::TpmCredentialMissing { .. }),
        "{error:?}"
    );
    assert!(text.contains("syncroh-keyseal.service"), "{text}");
    assert!(text.contains("never creates"), "{text}");
    assert!(!sealed.exists());
    assert!(store.device_record::<DeviceRecord>().unwrap().is_none());

    let plain = key(dir.path(), "plain.key", 7);
    load_path(KeyBackend::KeyFile, &plain, &store).unwrap();
    load_path(KeyBackend::Tpm, &key(dir.path(), "sealed", 7), &store).unwrap();
    let error = load_path(KeyBackend::Tpm, &sealed, &store).unwrap_err();
    assert!(
        matches!(error, KeyError::TpmCredentialMissing { .. }),
        "{error:?}"
    );

    let device = DeviceConfig {
        name: "a".to_owned(),
        key_file: None,
        key_backend: KeySource::Tpm,
    };
    let error = key_location_with(dir.path(), &device, None, &Keychain::none(), None).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("CREDENTIALS_DIRECTORY is not set"),
        "{error}"
    );
    let (backend, path) = key_location_with(
        dir.path(),
        &device,
        None,
        &Keychain::none(),
        Some(dir.path()),
    )
    .unwrap();
    assert_eq!(
        (backend, path),
        (KeyBackend::Tpm, KeyLocation::Path(sealed))
    );
}

/// A sealed start that loads the key but never becomes ready does not record the switch: the
/// admin may turn the TPM off again and the intact key file still starts the device.
#[test]
fn an_unconfirmed_switch_to_tpm_can_go_back() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let plain = key(dir.path(), "plain.key", 7);
    load_path(KeyBackend::KeyFile, &plain, &store).unwrap();
    let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 7);

    let loaded = load_path(KeyBackend::Tpm, &sealed, &store).unwrap();
    assert_eq!(loaded.backend(), KeyBackend::Tpm);
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
    let back = load_path(KeyBackend::KeyFile, &plain, &store).unwrap();
    assert_eq!(back.backend(), KeyBackend::KeyFile);
    // A ready start from the key file confirms nothing.
    confirm_backend(&store, back.backend(), back.fingerprint().unwrap()).unwrap();
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
}

fn mock_keychain() -> Keychain {
    Keychain::with_store(keyring_core::mock::Store::new().unwrap())
}

fn device(key_backend: KeySource, key_file: Option<PathBuf>) -> DeviceConfig {
    DeviceConfig {
        name: "a".to_owned(),
        key_file,
        key_backend,
    }
}

fn load_path(backend: KeyBackend, path: &Path, store: &Store) -> Result<DeviceKeys, KeyError> {
    load_from(
        backend,
        &KeyLocation::Path(path.to_owned()),
        store,
        &Keychain::none(),
    )
}

fn state_dir_with_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    (dir, store)
}

/// `auto` keeps a new device's key in the OS keychain when there is one, under an account
/// named after the state directory, and in the state directory otherwise.
#[test]
fn auto_picks_the_keychain_when_available_and_the_file_otherwise() {
    let auto = device(KeySource::Auto, None);
    let (dir, store) = state_dir_with_store();
    let keychain = mock_keychain();
    let keys = load(dir.path(), &auto, &store, &keychain).unwrap();
    assert_eq!(keys.backend(), KeyBackend::Keychain);
    assert_eq!(KeyBackend::Keychain.to_string(), "OS keychain");
    assert_eq!(recorded_backend(&store), KeyBackend::Keychain);
    assert!(!dir.path().join(KEY_FILE_NAME).exists());
    let account = keychain_account(dir.path()).unwrap();
    assert!(account.starts_with("device-seed-"), "{account}");
    assert_eq!(account.len(), "device-seed-".len() + 16);
    let again = load(dir.path(), &auto, &store, &keychain).unwrap();
    assert_eq!(again.fingerprint().unwrap(), keys.fingerprint().unwrap());

    let (dir, store) = state_dir_with_store();
    let keys = load(dir.path(), &auto, &store, &Keychain::none()).unwrap();
    assert_eq!(keys.backend(), KeyBackend::File);
    assert!(dir.path().join(KEY_FILE_NAME).exists());

    // A key file in the state directory without a record (an index store made anew) is
    // still this device's key; the keychain does not get a second identity.
    let (dir, store) = state_dir_with_store();
    let existing = key(dir.path(), KEY_FILE_NAME, 3);
    let keys = load(dir.path(), &auto, &store, &mock_keychain()).unwrap();
    assert_eq!(keys.backend(), KeyBackend::File);
    assert_eq!(keys.seed.as_bytes(), &[3; 32]);
    assert!(existing.exists());

    // `key_file` wins over everything.
    let (dir, store) = state_dir_with_store();
    let file = key(dir.path(), "own.key", 4);
    let keys = load(
        dir.path(),
        &device(KeySource::Auto, Some(file)),
        &store,
        &mock_keychain(),
    )
    .unwrap();
    assert_eq!(keys.backend(), KeyBackend::KeyFile);
}

/// A device that already has a key keeps it where the index store says it is: an M1/M2
/// config, which now parses as `auto`, loads the same state-directory key even when a
/// keychain is available.
#[test]
fn recorded_backend_wins_over_auto() {
    let auto = device(KeySource::Auto, None);
    let (dir, store) = state_dir_with_store();
    let before = load(
        dir.path(),
        &device(KeySource::File, None),
        &store,
        &Keychain::none(),
    )
    .unwrap();
    let keychain = mock_keychain();
    let after = load(dir.path(), &auto, &store, &keychain).unwrap();
    assert_eq!(after.backend(), KeyBackend::File);
    assert_eq!(after.fingerprint().unwrap(), before.fingerprint().unwrap());

    // The key gone from the recorded file backend is the same hard error as before.
    fs::remove_file(dir.path().join(KEY_FILE_NAME)).unwrap();
    let error = load(dir.path(), &auto, &store, &keychain).unwrap_err();
    assert!(
        matches!(
            error,
            KeyError::Missing {
                backend: KeyBackend::File,
                ..
            }
        ),
        "{error:?}"
    );

    // A recorded keychain key is read from the keychain, and `file` may not take over.
    let (dir, store) = state_dir_with_store();
    let keychain = mock_keychain();
    let first = load(dir.path(), &auto, &store, &keychain).unwrap();
    let second = load(dir.path(), &auto, &store, &keychain).unwrap();
    assert_eq!(second.backend(), KeyBackend::Keychain);
    assert_eq!(second.fingerprint().unwrap(), first.fingerprint().unwrap());
    let error = load(
        dir.path(),
        &device(KeySource::File, None),
        &store,
        &keychain,
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            KeyError::BackendChanged {
                recorded: KeyBackend::Keychain,
                configured: KeyBackend::File
            }
        ),
        "{error:?}"
    );
}

#[test]
fn explicit_keychain_without_a_store_is_a_hard_error() {
    let (dir, store) = state_dir_with_store();
    let error = load(
        dir.path(),
        &device(KeySource::Keychain, None),
        &store,
        &Keychain::none(),
    )
    .unwrap_err();
    assert!(
        matches!(error, KeyError::KeychainUnavailable { .. }),
        "{error:?}"
    );
    let text = error.to_string();
    assert!(text.contains("key_backend = \"keychain\""), "{text}");
    assert!(text.contains("not available"), "{text}");
    assert!(store.device_record::<DeviceRecord>().unwrap().is_none());
    assert!(!dir.path().join(KEY_FILE_NAME).exists());

    // A recorded keychain key with the keychain gone is a hard error too, never a new key.
    let keychain = mock_keychain();
    load(
        dir.path(),
        &device(KeySource::Auto, None),
        &store,
        &keychain,
    )
    .unwrap();
    let error = load(
        dir.path(),
        &device(KeySource::Auto, None),
        &store,
        &Keychain::none(),
    )
    .unwrap_err();
    assert!(
        matches!(error, KeyError::KeychainUnavailable { .. }),
        "{error:?}"
    );
    assert!(!dir.path().join(KEY_FILE_NAME).exists());
}

#[test]
fn missing_keychain_entry_with_recorded_keychain_is_a_hard_error() {
    let (dir, store) = state_dir_with_store();
    let keychain = mock_keychain();
    let auto = device(KeySource::Auto, None);
    load(dir.path(), &auto, &store, &keychain).unwrap();
    let account = keychain_account(dir.path()).unwrap();
    let mock = keychain.store().unwrap();
    keyring_core::Entry::new_in_store(mock, KEYCHAIN_SERVICE, &account)
        .unwrap()
        .delete_credential()
        .unwrap();

    let error = load(dir.path(), &auto, &store, &keychain).unwrap_err();
    assert!(
        matches!(&error, KeyError::KeychainMissing { account: missing } if *missing == account),
        "{error:?}"
    );
    assert!(error.to_string().contains("restore it"), "{error}");
    assert!(!dir.path().join(KEY_FILE_NAME).exists());
}

/// `store-in-keychain` (decision 16): the same key ends up in the keychain, recorded there,
/// and only the state directory's key file is deleted.
#[test]
fn store_in_keychain_keeps_the_fingerprint_and_deletes_only_the_state_file() {
    let (dir, store) = state_dir_with_store();
    let auto = device(KeySource::Auto, None);
    let before = load(dir.path(), &auto, &store, &Keychain::none()).unwrap();
    let fingerprint = before.fingerprint().unwrap();
    let unrelated = key(dir.path(), "other.key", 9);
    let keychain = mock_keychain();

    let error =
        store_in_keychain(dir.path(), &auto, &store, &Keychain::none(), fingerprint).unwrap_err();
    assert!(
        matches!(error, KeyError::KeychainUnavailable { .. }),
        "{error:?}"
    );
    let error = store_in_keychain(
        dir.path(),
        &device(KeySource::File, None),
        &store,
        &keychain,
        fingerprint,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("key_backend = \"file\""),
        "{error}"
    );
    assert!(dir.path().join(KEY_FILE_NAME).exists());
    assert_eq!(recorded_backend(&store), KeyBackend::File);

    let stored = store_in_keychain(dir.path(), &auto, &store, &keychain, fingerprint).unwrap();
    assert_eq!(stored, keychain_account(dir.path()).unwrap());
    assert!(!dir.path().join(KEY_FILE_NAME).exists());
    assert!(unrelated.exists());
    assert_eq!(recorded_backend(&store), KeyBackend::Keychain);
    let after = load(dir.path(), &auto, &store, &keychain).unwrap();
    assert_eq!(after.backend(), KeyBackend::Keychain);
    assert_eq!(after.fingerprint().unwrap(), fingerprint);

    let error = store_in_keychain(dir.path(), &auto, &store, &keychain, fingerprint).unwrap_err();
    assert!(error.to_string().contains("already"), "{error}");
}

/// The running key must be the state directory's, and a keychain entry holding another key
/// is never overwritten.
#[test]
fn store_in_keychain_checks_both_keys() {
    let (dir, store) = state_dir_with_store();
    let auto = device(KeySource::Auto, None);
    load(dir.path(), &auto, &store, &Keychain::none()).unwrap();
    let other = DeviceKeys::from_seed(Seed::from_bytes(&[1; 32]), KeyBackend::File);
    let keychain = mock_keychain();
    let error = store_in_keychain(
        dir.path(),
        &auto,
        &store,
        &keychain,
        other.fingerprint().unwrap(),
    )
    .unwrap_err();
    assert!(matches!(error, KeyError::WrongKey { .. }), "{error:?}");

    let mock = keychain.store().unwrap();
    let account = keychain_account(dir.path()).unwrap();
    keyring_core::Entry::new_in_store(mock, KEYCHAIN_SERVICE, &account)
        .unwrap()
        .set_secret(key_file_text(&Seed::from_bytes(&[1; 32])).as_bytes())
        .unwrap();
    let running = read_key_file(&dir.path().join(KEY_FILE_NAME)).unwrap();
    let running = DeviceKeys::from_seed(running, KeyBackend::File);
    let error = store_in_keychain(
        dir.path(),
        &auto,
        &store,
        &keychain,
        running.fingerprint().unwrap(),
    )
    .unwrap_err();
    assert!(
        matches!(error, KeyError::KeychainEntryTaken { .. }),
        "{error:?}"
    );
    assert!(dir.path().join(KEY_FILE_NAME).exists());
    assert_eq!(recorded_backend(&store), KeyBackend::File);
}

/// A `key_file` belongs to its owner and is never deleted; a TPM-sealed key stays sealed.
#[test]
fn store_in_keychain_refuses_key_file_and_tpm() {
    let (dir, store) = state_dir_with_store();
    let file = key(dir.path(), "own.key", 4);
    let with_file = device(KeySource::Auto, Some(file.clone()));
    let keys = load(dir.path(), &with_file, &store, &Keychain::none()).unwrap();
    let error = store_in_keychain(
        dir.path(),
        &with_file,
        &store,
        &mock_keychain(),
        keys.fingerprint().unwrap(),
    )
    .unwrap_err();
    assert!(
        matches!(&error, KeyError::KeyFileNotMoved { path } if *path == file),
        "{error:?}"
    );
    assert!(error.to_string().contains("key_file"), "{error}");
    assert!(file.exists());
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);

    let error = store_in_keychain(
        dir.path(),
        &device(KeySource::Tpm, None),
        &store,
        &mock_keychain(),
        keys.fingerprint().unwrap(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("TPM"), "{error}");
    assert!(file.exists());
}

/// A move that recorded the keychain but did not get to delete the key file is finished by
/// running it again.
#[test]
fn store_in_keychain_deletes_a_leftover_key_file() {
    let (dir, store) = state_dir_with_store();
    let auto = device(KeySource::Auto, None);
    let keys = load(dir.path(), &auto, &store, &Keychain::none()).unwrap();
    let fingerprint = keys.fingerprint().unwrap();
    let keychain = mock_keychain();
    store_in_keychain(dir.path(), &auto, &store, &keychain, fingerprint).unwrap();
    write_key_file(&dir.path().join(KEY_FILE_NAME), &keys.seed).unwrap();

    store_in_keychain(dir.path(), &auto, &store, &keychain, fingerprint).unwrap();
    assert!(!dir.path().join(KEY_FILE_NAME).exists());
    assert_eq!(recorded_backend(&store), KeyBackend::Keychain);
    let after = load(dir.path(), &auto, &store, &keychain).unwrap();
    assert_eq!(after.fingerprint().unwrap(), fingerprint);
}
