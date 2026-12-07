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
    let before = load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
    let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 7);

    let after = load_from(KeyBackend::Tpm, &sealed, &store).unwrap();
    assert_eq!(after.backend(), KeyBackend::Tpm);
    assert_eq!(after.fingerprint().unwrap(), before.fingerprint().unwrap());
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
    confirm_backend(&store, after.backend(), after.fingerprint().unwrap()).unwrap();
    assert_eq!(recorded_backend(&store), KeyBackend::Tpm);
    confirm_backend(&store, after.backend(), after.fingerprint().unwrap()).unwrap();
    assert!(load_from(KeyBackend::Tpm, &sealed, &store).is_ok());

    let error = load_from(KeyBackend::KeyFile, &plain, &store).unwrap_err();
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
    load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
    let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 8);

    let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
    assert!(matches!(error, KeyError::WrongKey { .. }), "{error:?}");
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
}

/// Only a key file moves to the TPM; the state directory's own key does not.
#[test]
fn state_directory_key_does_not_move_to_tpm() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let created = load_from(KeyBackend::File, &dir.path().join(KEY_FILE_NAME), &store).unwrap();
    let sealed = dir.path().join(TPM_CREDENTIAL_NAME);
    write_key_file(&sealed, &created.seed).unwrap();

    let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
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

    let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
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
    load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
    load_from(KeyBackend::Tpm, &key(dir.path(), "sealed", 7), &store).unwrap();
    let error = load_from(KeyBackend::Tpm, &sealed, &store).unwrap_err();
    assert!(
        matches!(error, KeyError::TpmCredentialMissing { .. }),
        "{error:?}"
    );

    let device = DeviceConfig {
        name: "a".to_owned(),
        key_file: None,
        key_backend: KeySource::Tpm,
    };
    let error = key_location_with(dir.path(), &device, None).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("CREDENTIALS_DIRECTORY is not set"),
        "{error}"
    );
    let (backend, path) = key_location_with(dir.path(), &device, Some(dir.path())).unwrap();
    assert_eq!((backend, path), (KeyBackend::Tpm, sealed));
}

/// A sealed start that loads the key but never becomes ready does not record the switch: the
/// admin may turn the TPM off again and the intact key file still starts the device.
#[test]
fn an_unconfirmed_switch_to_tpm_can_go_back() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("index")).unwrap();
    let plain = key(dir.path(), "plain.key", 7);
    load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
    let sealed = key(dir.path(), TPM_CREDENTIAL_NAME, 7);

    let loaded = load_from(KeyBackend::Tpm, &sealed, &store).unwrap();
    assert_eq!(loaded.backend(), KeyBackend::Tpm);
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
    let back = load_from(KeyBackend::KeyFile, &plain, &store).unwrap();
    assert_eq!(back.backend(), KeyBackend::KeyFile);
    // A ready start from the key file confirms nothing.
    confirm_backend(&store, back.backend(), back.fingerprint().unwrap()).unwrap();
    assert_eq!(recorded_backend(&store), KeyBackend::KeyFile);
}
