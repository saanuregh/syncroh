// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Behaviour tests of the `syncroh` binary beyond the plan's five: admin promotion paths,
//! per-device spec versions, config reload on change, conflict listing, quiet broken pipes,
//! the signing-plan check, the admin rule, init's early checks, the socket directory rule and
//! `store vacuum`.

mod cli_support;

use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Command as Command_, Stdio};
use std::time::{Duration, Instant};

use cli_support::*;
use syncroh_node::api::{Command, Reply, call};

/// The line of `cluster status` for device `name`.
fn device_line(status: &str, name: &str) -> String {
    status
        .lines()
        .find(|line| line.starts_with(&format!("device {name} ")))
        .unwrap_or_else(|| panic!("no line for {name} in:\n{status}"))
        .to_owned()
}

/// A device that is not an admin can promote itself with the recovery words: the root signs
/// its certificate and the spec update, since its own key may not sign specs yet. A device
/// that never connected cannot be certified (its full key is unknown), and `cluster status`
/// shows which spec version each device runs.
#[test]
fn promotion_paths_and_device_spec_versions() {
    let pair = Pair::start();
    let (a, b) = (&pair.a, &pair.b);

    // c is listed in the spec but never runs.
    let c_key = a.path("c.key");
    let keygen = a.ok(&["device", "keygen", c_key.to_str().unwrap(), "--name", "c"]);
    let spec = a.path("spec");
    let spec_arg = spec.to_str().unwrap();
    a.ok(&["cluster", "export", spec_arg, "--force"]);
    let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    text += &format!(
        "\n[[device]]\nname = \"c\"\nfingerprint = {:?}\nendpoint_id = {:?}\n",
        quoted(&keygen, "fingerprint"),
        quoted(&keygen, "endpoint_id")
    );
    fs::write(spec.join("cluster.toml"), text).unwrap();
    a.ok(&["cluster", "apply", spec_arg]);

    let words = a.path("words.txt");
    let words_arg = words.to_str().unwrap();
    let refused = a.fails(&["admin", "promote", "c", "--words-file", words_arg]);
    assert!(
        refused.contains("connect to this one once"),
        "stderr: {refused}"
    );

    wait_until("a sees b on the current spec", || {
        device_line(&a.ok(&["cluster", "status"]), "b").contains(" current")
    });
    let status = a.ok(&["cluster", "status"]);
    assert!(
        device_line(&status, "a").contains("current this"),
        "{status}"
    );
    assert!(device_line(&status, "c").contains(" unknown"), "{status}");

    let b_words = b.path("words.txt");
    write_words(&b_words, 7);
    let promoted = b.ok(&[
        "admin",
        "promote",
        "b",
        "--words-file",
        b_words.to_str().unwrap(),
    ]);
    assert!(promoted.contains("applied 2 log entries"), "{promoted}");
    assert!(promoted.contains("b is now an admin"), "{promoted}");
    wait_until("a sees b as an admin", || {
        a.ok(&["device", "list"])
            .lines()
            .any(|line| line.starts_with("b ") && line.contains("admin"))
    });
    wait_until("b reports the new head to a", || {
        device_line(&a.ok(&["cluster", "status"]), "b").contains(" current")
    });
}

/// The daemon reloads `syncroh.toml` when it changes, without SIGHUP (decision 19).
#[test]
fn config_change_is_reloaded() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    let folder = a.folder("photos");
    fs::create_dir_all(folder.join(".syncroh")).unwrap();
    let mut text = fs::read_to_string(a.config_path()).unwrap();
    text += &format!(
        "\n[[folder]]\nid = \"photos\"\npath = {:?}\n",
        folder.to_str().unwrap()
    );
    fs::write(a.config_path(), text).unwrap();
    wait_until("the new folder runs", || {
        a.ok(&["folder", "list"]).contains("folder photos running")
    });
    daemon.stop();
}

/// `init` names its root as the cluster ID too, and `store vacuum` asks the daemon to empty
/// the store archives, of which a new cluster has none.
#[test]
fn new_cluster_id_and_store_vacuum() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    let root = a.init(7);
    let config = fs::read_to_string(a.config_path()).unwrap();
    assert!(config.contains(&format!("root = {root:?}")), "{config}");
    assert!(config.contains(&format!("id = {root:?}")), "{config}");
    let daemon = a.start();
    assert_eq!(a.ok(&["store", "vacuum"]).trim(), "removed 0 archived rows");
    daemon.stop();
}

/// `pause` outlives the daemon, `sync` says why it cannot sync, and a client can stop the daemon.
#[test]
fn pause_survives_a_restart_and_a_client_can_stop_the_daemon() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    a.ok(&["pause"]);
    assert!(a.fails(&["sync"]).contains("syncroh unpause"));
    let reply = call(&a.socket(), Command::Shutdown).unwrap();
    assert!(matches!(reply, Reply::Done), "{reply:?}");
    wait_until("the daemon has stopped", || !a.socket().exists());
    drop(daemon);

    let daemon = a.start();
    assert!(a.ok(&["status"]).contains("syncing is paused"));
    a.ok(&["unpause"]);
    assert!(!a.ok(&["status"]).contains("syncing is paused"));
    daemon.stop();
}

/// `conflict list` reads conflict copies from the folder index, so a copy is listed whoever
/// made it and after a restart.
#[test]
fn conflict_list_reads_the_index() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    a.ok(&["folder", "add", "docs", a.folder("docs").to_str().unwrap()]);
    a.ok(&["folder", "share", "docs", "a"]);
    let copy = "notes.syncroh-conflict-20240101-120000-deadbeef-01020304.txt";
    fs::write(a.folder("docs").join(copy), b"theirs").unwrap();
    fs::write(a.folder("docs").join("notes.txt"), b"mine").unwrap();
    wait_until("the copy is listed", || {
        a.ok(&["conflict", "list"])
            .contains(&format!("docs {copy}"))
    });
    assert!(!a.ok(&["conflict", "list"]).contains("docs notes.txt"));
    daemon.stop();

    let daemon = a.start();
    wait_until("the copy is listed after a restart", || {
        a.ok(&["conflict", "list"])
            .contains(&format!("docs {copy}"))
    });
    daemon.stop();
}

/// A second daemon on another state directory cannot take over the API of the first.
#[test]
fn a_socket_in_use_is_refused() {
    let (a, b) = (Device::new("a"), Device::new("b"));
    for device in [&a, &b] {
        device.write_config(None, &[], None);
        device.init(7);
    }
    let daemon = a.start();
    let mut second = b
        .command(&["run", "--socket", a.socket().to_str().unwrap()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + WAIT;
    while second.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = second.kill();
    let output = second.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("already answers at"), "stderr: {stderr}");
    assert!(a.ok(&["status"]).starts_with("device a "));
    daemon.stop();
}

/// Output into a closed pipe, as with `| head`, ends the command quietly.
#[test]
fn closed_stdout_pipe_is_quiet() {
    let a = Device::new("a");
    a.write_config(None, &[], Some(&format!("sha384:{}", "ab".repeat(48))));
    let mut child = a
        .command(&["config", "check"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let status = child.wait().unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(status.success(), "status {status}, stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
}

/// A daemon played by the test, which only the Unix socket makes easy; the CLI's check is the same
/// everywhere.
#[cfg(unix)]
mod signing_plan {
    use std::os::unix::net::UnixListener;

    use syncroh_node::api::{ApiError, Request, Response, read_frame, write_frame};
    use syncroh_node::syncroh_core::crypto::{Seed, SigningKey};
    use syncroh_node::syncroh_core::log::{EntryBody, LogHash};
    use syncroh_node::syncroh_core::spec::{SpecFile, SpecFiles, parse_spec_dir};
    use syncroh_node::text::hex;

    use super::*;

    /// A device key's fingerprint and public key from a fixed seed.
    fn device_key(seed: u8) -> SigningKey {
        SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), "device").unwrap()
    }

    /// `cluster.toml` with devices a and b (keys from seeds 1 and 2) on `base`.
    fn two_device_spec(base: LogHash, admins: &str) -> String {
        let mut text = format!("format = 1\nbase = \"{base}\"\nadmins = [{admins}]\n");
        for (name, seed) in [("a", 1u8), ("b", 2u8)] {
            text += &format!(
                "\n[[device]]\nname = {name:?}\nfingerprint = \"sha384:{}\"\nendpoint_id = \"{}\"\n",
                device_key(seed).public().fingerprint(),
                hex(&[seed; 32])
            );
        }
        text
    }

    /// The CLI checks the daemon's signing plan before it asks for the recovery words: a plan
    /// that certifies a device the spec does not add is refused, nothing is signed, and the
    /// changes were shown first.
    #[test]
    fn signing_plan_with_an_extra_certificate_is_refused() {
        let dir = TempDir::new().unwrap();
        let base = LogHash::from_bytes([9; 48]);
        let files = |admins: &str| SpecFiles {
            files: vec![SpecFile {
                name: "cluster.toml".to_owned(),
                contents: two_device_spec(base, admins),
            }],
        };
        let head = parse_spec_dir(&files("\"a\"")).unwrap();
        let spec_dir = dir.path().join("spec");
        fs::create_dir(&spec_dir).unwrap();
        fs::write(
            spec_dir.join("cluster.toml"),
            two_device_spec(base, "\"a\", \"b\""),
        )
        .unwrap();

        let socket = dir.path().join("fake.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let fake = std::thread::spawn(move || {
            let mut answered = Vec::new();
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let request: Request = read_frame(&mut stream).unwrap();
                let response: Response = match request.command {
                    Command::ClusterExport { at: None } => Ok(Reply::Spec(head.clone())),
                    Command::PrepareAdminApply { .. } => {
                        let certificate = |seed| EntryBody::AdminCert {
                            device: device_key(seed).public().fingerprint(),
                            key: device_key(seed).public(),
                        };
                        Ok(Reply::AdminPlan {
                            head: base,
                            root: format!("sha384:{}", "ab".repeat(48)),
                            certificates: vec![certificate(2), certificate(3)],
                            sign_spec_as_root: false,
                        })
                    }
                    other => Err(ApiError::new(format!("unexpected {other:?}"))),
                };
                answered.push(response.is_ok());
                write_frame(&mut stream, &response).unwrap();
            }
            answered
        });

        let output = Command_::new(binary())
            .arg("--config")
            .arg(dir.path().join("syncroh.toml"))
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--socket")
            .arg(&socket)
            .args(["cluster", "apply", spec_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "stdout: {stdout}");
        assert!(
            stdout.contains("+ admin b"),
            "the changes come first: {stdout}"
        );
        assert!(
            stderr.contains("refusing the daemon's signing plan")
                && stderr.contains("which the spec does not add as an admin"),
            "stderr: {stderr}"
        );
        assert!(!stderr.contains("recovery words"), "no prompt: {stderr}");
        assert_eq!(fake.join().unwrap(), vec![true, true]);
    }
}

/// A spec without admins is refused on apply, and `config check` reports it offline, also in
/// CI where no syncroh.toml exists at the default path.
#[test]
fn spec_without_admins_is_refused() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    let spec = a.path("spec");
    let spec_arg = spec.to_str().unwrap();
    a.ok(&["cluster", "export", spec_arg]);
    let text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    fs::write(
        spec.join("cluster.toml"),
        text.replace("admins = [\"a\"]", "admins = []"),
    )
    .unwrap();
    let refused = a.fails(&["cluster", "apply", spec_arg]);
    assert!(refused.contains("names no admin"), "stderr: {refused}");
    let demoted = a.fails(&["admin", "demote", "a"]);
    assert!(demoted.contains("names no admin"), "stderr: {demoted}");
    daemon.stop();

    let home = TempDir::new().unwrap();
    let output = Command_::new(binary())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_DATA_HOME", home.path().join("data"))
        .args(["config", "check", spec_arg])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "stdout: {stdout}");
    assert!(
        stdout.contains("not found, so only the spec is checked"),
        "{stdout}"
    );
    assert!(
        stdout.contains("cluster.toml: error: the spec names no admin"),
        "{stdout}"
    );
}

/// `init` checks everything it can before it shows words or writes anything: a missing key
/// file, a managed config without a root and a name the spec cannot hold all leave the
/// config as it was.
#[test]
fn init_refuses_before_writing() {
    let a = Device::new("a");
    let words = a.path("words.txt");
    write_words(&words, 7);
    let words_arg = words.to_str().unwrap();

    a.write_config(Some(&a.path("missing.key")), &[], None);
    let before = fs::read_to_string(a.config_path()).unwrap();
    let refused = a.fails(&["init", "--words-file", words_arg]);
    assert!(refused.contains("missing.key"), "stderr: {refused}");
    assert_eq!(fs::read_to_string(a.config_path()).unwrap(), before);

    a.write_config(None, &[], None);
    let before = fs::read_to_string(a.config_path()).unwrap();
    let mut permissions = fs::metadata(a.config_path()).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(a.config_path(), permissions).unwrap();
    let refused = a.fails(&["init", "--words-file", words_arg]);
    assert!(refused.contains("managed"), "stderr: {refused}");
    assert_eq!(fs::read_to_string(a.config_path()).unwrap(), before);
    fs::remove_file(a.config_path()).unwrap();

    let refused = a.fails(&["init", "--words-file", words_arg, "--name", "bad\"name"]);
    assert!(
        refused.contains("cannot be used in the cluster spec"),
        "stderr: {refused}"
    );
    assert!(!a.config_path().exists());
    // The name is checked before any key is loaded, so the refusal leaves no key file; with
    // `key_backend = "auto"` it also never reaches a keychain.
    assert!(!a.path("state").join("device.key").exists());

    // A clean run then works, and the config is written last with the escaped-safe name.
    // Without a config, `key_backend = "auto"` picks the macOS login keychain or the Windows
    // Credential Manager, which a test must not write to, so this last step runs where auto
    // falls back to a file here.
    if cfg!(any(target_os = "macos", windows)) {
        return;
    }
    a.ok(&["init", "--words-file", words_arg, "--name", "a"]);
    assert!(
        fs::read_to_string(a.config_path())
            .unwrap()
            .contains("name = \"a\"")
    );
}

/// The daemon refuses to put its socket in an existing directory open to other users rather
/// than change that directory's mode.
#[cfg(unix)]
#[test]
fn open_socket_directory_is_refused() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let dir = a.socket().parent().unwrap().to_owned();
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let refused = a.fails(&["run"]);
    assert!(refused.contains("open to other users"), "stderr: {refused}");
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
}

/// A socket path too long for a Unix socket address is named as such, in plain words.
#[cfg(unix)]
#[test]
fn too_long_socket_path_is_explained() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let long_socket = a.path(&format!("{}/api.sock", "s".repeat(120)));
    let output = Command_::new(binary())
        .arg("--config")
        .arg(a.config_path())
        .arg("--state-dir")
        .arg(a.path("state"))
        .arg("--socket")
        .arg(&long_socket)
        .arg("run")
        .env("HOME", a.path("home"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("too long for a Unix socket"),
        "stderr: {stderr}"
    );
}

/// `device key` reads a key file that systemd's `LoadCredential=` made group-readable (mode
/// 0440) when it lies in `$CREDENTIALS_DIRECTORY`, refuses it anywhere else, and falls back to
/// reading the key itself when the socket path is too long for a Unix socket.
#[cfg(unix)]
#[test]
fn device_key_reads_systemd_credentials_and_long_socket_paths() {
    let device = Device::new("s");
    let credentials = device.path("credentials");
    fs::create_dir(&credentials).unwrap();
    let key = credentials.join("device-key");
    let keygen = device.ok(&["device", "keygen", key.to_str().unwrap(), "--name", "s"]);
    let fingerprint = quoted(&keygen, "fingerprint");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o440)).unwrap();
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o500)).unwrap();
    device.write_config(Some(&key), &[], Some(&fingerprint));

    let refused = device.fails(&["device", "key"]);
    assert!(
        refused.contains("may be read or written by others"),
        "{refused}"
    );
    let output = device
        .command(&["device", "key"])
        .env("CREDENTIALS_DIRECTORY", &credentials)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        quoted(&String::from_utf8(output.stdout).unwrap(), "fingerprint"),
        fingerprint
    );

    let long_socket = device.path(&format!("{}/api.sock", "s".repeat(120)));
    let output = Command_::new(binary())
        .arg("--config")
        .arg(device.config_path())
        .arg("--state-dir")
        .arg(device.path("state"))
        .arg("--socket")
        .arg(&long_socket)
        .args(["device", "key"])
        .env("CREDENTIALS_DIRECTORY", &credentials)
        .env("HOME", device.path("home"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        quoted(&String::from_utf8(output.stdout).unwrap(), "fingerprint"),
        fingerprint
    );
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700)).unwrap();
}
