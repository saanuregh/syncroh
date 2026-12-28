// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Behaviour tests of the `syncroh` binary: the local API's owner check, cluster spec
//! diff/apply, admin promotion with the recovery words, `config check`, and trash restore.

mod cli_support;

use std::fs;

use cli_support::*;
use syncroh_node::store::Store;
use syncroh_node::syncroh_core::log::{EntryBody, Log};
use syncroh_node::syncroh_core::spec::parse_fingerprint;

/// Another user may not use the daemon's API even when the socket's file permissions would
/// let them connect: the daemon checks the peer's credentials, and the client checks the
/// daemon's. Switching users needs root, so
/// this runs only as root (the NixOS VM test) and is skipped otherwise. The tests of
/// `syncroh-windows` check the same for Windows' named pipe.
#[cfg(unix)]
#[test]
fn api_socket_rejects_other_uid() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::process::Command;

    let probe = TempDir::new().unwrap();
    if fs::metadata(probe.path()).unwrap().uid() != 0 {
        println!("skipping api_socket_rejects_other_uid: switching users needs root");
        return;
    }
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    let socket_dir = a.socket().parent().unwrap().to_owned();
    assert_eq!(
        fs::metadata(&socket_dir).unwrap().mode() & 0o777,
        0o700,
        "socket directory is owner-only"
    );
    assert_eq!(
        fs::metadata(a.socket()).unwrap().mode() & 0o777,
        0o600,
        "socket is owner-only"
    );

    // Open the path to everyone, so only the credential check stands in the way.
    let open = |path: &std::path::Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    open(a.dir.path(), 0o755);
    open(&socket_dir, 0o755);
    open(&a.socket(), 0o777);
    let bin_dir = TempDir::new().unwrap();
    open(bin_dir.path(), 0o755);
    let bin = bin_dir.path().join("syncroh");
    fs::copy(binary(), &bin).unwrap();
    open(&bin, 0o755);

    let nobody = {
        use std::os::unix::process::CommandExt;
        Command::new(&bin)
            .uid(65534)
            .gid(65534)
            .arg("--config")
            .arg("/nonexistent/syncroh.toml")
            .arg("--state-dir")
            .arg("/nonexistent")
            .arg("--socket")
            .arg(a.socket())
            .arg("status")
            .output()
            .unwrap()
    };
    let stderr = String::from_utf8_lossy(&nobody.stderr);
    assert!(!nobody.status.success(), "another user got an answer");
    // The client refuses a socket served by another user before sending anything, and the
    // daemon refuses the other user's connection on its own.
    assert!(
        stderr.contains("refusing the socket") && stderr.contains("served by user 0"),
        "stderr: {stderr}"
    );
    wait_until("the daemon logs the refusal", || {
        daemon
            .log()
            .contains("refused an API connection from another user")
    });

    // The owner still gets answers.
    assert!(a.ok(&["status"]).starts_with("device a "));
    daemon.stop();
}

/// `cluster diff` shows the changes and records the head as the spec's base; `cluster apply`
/// signs the spec with the admin's device key and appends it to the membership log. An apply
/// whose base is no longer the head is refused until the spec is diffed again.
#[test]
fn cluster_diff_then_apply_signs_and_logs() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    let root = a.init(7);
    let (device_fp, _) = a.key();
    let daemon = a.start();
    assert!(a.ok(&["cluster", "status"]).contains("entries=3"));

    let spec = a.path("spec");
    let spec_arg = spec.to_str().unwrap();
    a.ok(&["cluster", "export", spec_arg]);
    let exported = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    // Drop the base, so diff has to write it, and share a new folder.
    let edited: String = exported
        .lines()
        .filter(|line| !line.starts_with("base = "))
        .map(|line| format!("{line}\n"))
        .collect::<String>()
        + "\n[[folder]]\nid = \"docs\"\ndevices = [\"a\"]\n";
    fs::write(spec.join("cluster.toml"), edited).unwrap();

    let diff = a.ok(&["cluster", "diff", spec_arg]);
    assert!(diff.contains("+ folder docs devices=a"), "diff: {diff}");
    assert!(diff.contains("base set to sha384:"), "diff: {diff}");
    let head = field(&diff, "base set to ").to_owned();
    assert!(
        fs::read_to_string(spec.join("cluster.toml"))
            .unwrap()
            .contains(&head)
    );

    let applied = a.ok(&["cluster", "apply", spec_arg]);
    assert!(applied.contains("applied 1 log entry"), "apply: {applied}");
    assert!(a.ok(&["cluster", "status"]).contains("entries=4"));
    assert!(a.ok(&["cluster", "apply", spec_arg]).contains("no changes"));

    // Another change on the old base is refused until it is diffed against the new head.
    fs::write(
        spec.join("no-deletes.cedar"),
        "forbid (principal, action == Action::\"Delete\", resource);\n",
    )
    .unwrap();
    let stale = a.fails(&["cluster", "apply", spec_arg]);
    assert!(stale.contains("diff it again"), "stale apply: {stale}");
    assert!(
        a.ok(&["cluster", "diff", spec_arg])
            .contains("+ policy no-deletes.cedar")
    );
    a.ok(&["cluster", "apply", spec_arg]);
    assert!(a.ok(&["cluster", "status"]).contains("entries=5"));
    daemon.stop();

    // The log verifies from the pinned root; the applies are signed by this device's key.
    let store = Store::open(a.path("state/index.redb")).unwrap();
    let root = parse_fingerprint(&root).unwrap();
    let log = Log::verify_from_root(&root, &store.log_entries().unwrap()).unwrap();
    let entries: Vec<_> = log.entries().collect();
    assert_eq!(entries.len(), 5);
    let device_fp = parse_fingerprint(&device_fp).unwrap();
    for entry in &entries[3..] {
        let signers: Vec<_> = entry
            .signatures
            .entries()
            .iter()
            .map(|(fp, _)| *fp)
            .collect();
        assert_eq!(signers, vec![device_fp]);
        assert!(matches!(entry.body, EntryBody::SpecUpdate { .. }));
    }
    let spec = log.head_spec();
    assert_eq!(spec.folders[0].id, "docs");
    assert_eq!(spec.policies[0].name, "no-deletes.cedar");
}

/// A spec that makes a device an admin needs the recovery words (decisions 49, 54): without
/// them nothing is signed. With them the CLI signs the device's certificate with the root key
/// in its own process, using the public key the admin stored when that device connected, the
/// admin signs the spec, and the promoted device learns it is an admin.
#[test]
fn apply_with_new_admin_requires_words() {
    let pair = Pair::start();
    let (a, b) = (&pair.a, &pair.b);
    let spec = a.path("spec");
    let spec_arg = spec.to_str().unwrap();
    a.ok(&["cluster", "export", spec_arg, "--force"]);
    let text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    assert!(text.contains("admins = [\"a\"]"), "exported: {text}");
    fs::write(
        spec.join("cluster.toml"),
        text.replace("admins = [\"a\"]", "admins = [\"a\", \"b\"]"),
    )
    .unwrap();
    let head = |device: &Device| field(&device.ok(&["cluster", "status"]), "cluster ").to_owned();
    let before = head(a);

    let refused = a.fails(&["cluster", "apply", spec_arg]);
    assert!(
        refused.contains("adding admin b needs the recovery words"),
        "stderr: {refused}"
    );
    assert_eq!(head(a), before, "nothing was appended");

    let wrong = a.path("wrong-words.txt");
    write_words(&wrong, 8);
    let wrong_arg = wrong.to_str().unwrap();
    let refused = a.fails(&["cluster", "apply", spec_arg, "--words-file", wrong_arg]);
    assert!(
        refused.contains("not this cluster's root"),
        "stderr: {refused}"
    );
    assert_eq!(head(a), before, "nothing was appended");

    let words = a.path("words.txt");
    let applied = a.ok(&[
        "cluster",
        "apply",
        spec_arg,
        "--words-file",
        words.to_str().unwrap(),
    ]);
    assert!(
        applied.contains("applied 2 log entries"),
        "apply: {applied}"
    );
    assert!(applied.contains("+ admin b"), "apply: {applied}");
    let listed = a.ok(&["device", "list"]);
    assert!(
        listed
            .lines()
            .any(|line| line.starts_with("b ") && line.contains("admin")),
        "devices: {listed}"
    );
    wait_until("b sees itself as an admin", || {
        b.ok(&["device", "list"])
            .lines()
            .any(|line| line.starts_with("b ") && line.contains("this,admin"))
    });
}

/// `config check` validates syncroh.toml and a spec directory offline, reports policy errors
/// with their file and line, and exits non-zero while any remain.
#[test]
fn config_check_reports_policy_errors() {
    let a = Device::new("a");
    let root = format!("sha384:{}", "ab".repeat(48));
    a.write_config(None, &[], Some(&root));
    let spec = a.path("spec");
    fs::create_dir(&spec).unwrap();
    fs::write(
        spec.join("cluster.toml"),
        format!(
            "format = 1\nadmins = [\"a\"]\n\n[[device]]\nname = \"a\"\nfingerprint = \
             \"sha384:{}\"\nendpoint_id = \"{}\"\n\n[[folder]]\nid = \"docs\"\ndevices = [\"a\"]\n",
            "cd".repeat(48),
            "ef".repeat(32)
        ),
    )
    .unwrap();
    fs::write(
        spec.join("broken.cedar"),
        "forbid (principal, action, resource)\n",
    )
    .unwrap();
    fs::write(
        spec.join("good.cedar"),
        "forbid (principal, action == Action::\"Delete\", resource);\n",
    )
    .unwrap();

    let output = a.run(&["config", "check", spec.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "stdout: {stdout}");
    assert!(
        stdout.contains("syncroh.toml: ok, device a"),
        "stdout: {stdout}"
    );
    let broken = stdout
        .lines()
        .find(|line| line.contains("broken.cedar"))
        .unwrap_or_else(|| panic!("no finding for broken.cedar in: {stdout}"));
    assert!(broken.contains(": error: "), "finding: {broken}");
    assert!(
        broken.contains("broken.cedar:1"),
        "finding has a line: {broken}"
    );
    assert!(!stdout.contains("good.cedar"), "stdout: {stdout}");
    assert!(stderr.contains("1 policy error"), "stderr: {stderr}");

    fs::remove_file(spec.join("broken.cedar")).unwrap();
    let fixed = a.ok(&["config", "check", spec.to_str().unwrap()]);
    assert!(fixed.contains("1 policy file(s)"), "stdout: {fixed}");

    // A broken syncroh.toml fails on its own.
    fs::write(a.config_path(), "[device]\nname = \"a\"\nbogus = 1\n").unwrap();
    assert!(a.fails(&["config", "check"]).contains("syncroh.toml"));
}

/// A file deleted on one device goes to the other device's trash, where `trash list` shows it
/// and `trash restore` puts it back.
#[test]
fn trash_restore_via_cli() {
    let pair = Pair::start();
    let (a, b) = (&pair.a, &pair.b);
    fs::write(a.folder("docs").join("notes.txt"), b"keep me").unwrap();
    let synced = b.folder("docs").join("notes.txt");
    wait_until("b has notes.txt", || {
        fs::read(&synced).is_ok_and(|bytes| bytes == b"keep me")
    });

    fs::remove_file(a.folder("docs").join("notes.txt")).unwrap();
    wait_until("b trashed notes.txt", || {
        b.ok(&["trash", "list", "docs"]).contains("notes.txt")
    });
    assert!(!synced.exists());
    let listed = b.ok(&["trash", "list", "docs"]);
    let row = listed
        .lines()
        .find(|line| line.ends_with(" notes.txt"))
        .unwrap();
    assert!(row.contains(" deleted file 7B "), "row: {row}");

    let restored = b.ok(&["trash", "restore", "docs", "notes.txt"]);
    assert!(
        restored.contains("restored notes.txt"),
        "restore: {restored}"
    );
    assert_eq!(fs::read(&synced).unwrap(), b"keep me");
    assert!(!b.ok(&["trash", "list", "docs"]).contains("notes.txt"));
    // The restored file is a new local change, so it comes back on a as well.
    wait_until("a has notes.txt again", || {
        fs::read(a.folder("docs").join("notes.txt")).is_ok_and(|bytes| bytes == b"keep me")
    });
}

/// Regression: a symlinked policy file was skipped, so `config check` and `cluster diff`
/// reported a spec without it and "no changes"; it is refused instead.
#[cfg(unix)]
#[test]
fn symlinked_spec_files_are_refused() {
    let a = Device::new("a");
    let root = format!("sha384:{}", "ab".repeat(48));
    a.write_config(None, &[], Some(&root));
    let spec = a.path("spec");
    fs::create_dir(&spec).unwrap();
    fs::write(
        spec.join("cluster.toml"),
        format!(
            "format = 1\nadmins = [\"a\"]\n\n[[device]]\nname = \"a\"\nfingerprint = \
             \"sha384:{}\"\nendpoint_id = \"{}\"\n",
            "cd".repeat(48),
            "ef".repeat(32)
        ),
    )
    .unwrap();
    let elsewhere = a.path("deny.cedar");
    fs::write(
        &elsewhere,
        "forbid (principal, action == Action::\"Delete\", resource);\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, spec.join("deny.cedar")).unwrap();

    let out = a.fails(&["config", "check", spec.to_str().unwrap()]);
    assert!(out.contains("deny.cedar is a symlink"), "{out}");
}

/// Regression: a FIFO as `--words-file` hung `init`; only a regular file is read.
#[cfg(unix)]
#[test]
fn fifo_words_file_is_refused_without_hanging() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    let fifo = a.path("words.fifo");
    #[cfg(not(target_vendor = "apple"))]
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    // rustix has no mknodat or mkfifoat on Apple platforms.
    #[cfg(target_vendor = "apple")]
    assert!(
        std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut child = a
        .command(&["init", "--words-file", fifo.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("init blocked on the FIFO");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not a regular file"), "{stderr}");
}

/// Regression: `status` and `device key` read syncroh.toml again and failed while it was
/// invalid; they answer from the config the daemon runs with.
#[test]
fn status_and_device_key_answer_while_the_config_is_invalid() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    fs::write(a.config_path(), "[device]\nname = \"a\"\nbogus = 1\n").unwrap();
    let status = a.ok(&["status"]);
    assert!(status.contains("device a "), "{status}");
    let key = a.ok(&["device", "key"]);
    assert!(key.contains("name = \"a\""), "{key}");
    daemon.stop();
}

/// A daemon that is killed, as Windows does at logoff, leaves nothing that keeps the next one
/// from starting or that it takes for a change.
#[test]
fn a_killed_daemon_starts_again_with_its_files() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    let docs = a.folder("docs");
    a.ok(&["folder", "add", "docs", docs.to_str().unwrap()]);
    fs::write(docs.join("keep.txt"), "kept").unwrap();
    a.ok(&["sync"]);
    daemon.kill();

    let daemon = a.start();
    a.ok(&["sync"]);
    assert_eq!(fs::read_to_string(docs.join("keep.txt")).unwrap(), "kept");
    let status = a.ok(&["status"]);
    assert!(
        status
            .lines()
            .any(|line| line.starts_with("folder docs running")),
        "{status}"
    );
    daemon.stop();
}

/// A folder restored without its `.syncroh/identity` stops; `folder rebind` shows where it
/// points, refuses without a confirmation, and with `--yes` binds it and starts it again with
/// its files kept.
#[test]
fn folder_rebind_recovers_an_identity_mismatch() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    a.init(7);
    let daemon = a.start();
    let docs = a.folder("docs");
    a.ok(&["folder", "add", "docs", docs.to_str().unwrap()]);
    fs::write(docs.join("keep.txt"), "kept").unwrap();
    a.ok(&["sync"]);
    daemon.stop();

    // Restored from a backup that left out .syncroh/identity.
    fs::remove_file(docs.join(".syncroh/identity")).unwrap();
    let daemon = a.start();
    assert!(
        a.ok(&["status"])
            .contains("identity does not name this folder")
    );
    let refused = a.fails(&["folder", "rebind", "docs"]);
    assert!(refused.contains("pass --yes"), "{refused}");
    assert!(!docs.join(".syncroh/identity").exists());

    let out = a.ok(&["folder", "rebind", "docs", "--yes"]);
    assert!(
        out.contains(&format!("points at {}", docs.display())),
        "{out}"
    );
    assert!(out.contains(".syncroh/identity is missing"), "{out}");
    assert!(out.contains("counts as deleted"), "{out}");
    wait_until("docs runs again", || {
        a.ok(&["status"])
            .lines()
            .any(|line| line.starts_with("folder docs running"))
    });
    a.ok(&["sync"]);
    assert_eq!(fs::read_to_string(docs.join("keep.txt")).unwrap(), "kept");
    assert!(docs.join(".syncroh/identity").exists());
    assert!(
        a.fails(&["folder", "rebind", "docs", "--yes"])
            .contains("nothing to rebind")
    );
    daemon.stop();
}
