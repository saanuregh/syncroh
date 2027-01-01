// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end tests: three real `syncroh` daemons on localhost, driven through the CLI. Device
//! `a` creates the cluster; `b` and `c` start unenrolled with their own keys and are enrolled
//! headlessly through `cluster.toml` (decision 26). All three share folder `docs`.

mod cli_support;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cli_support::*;

#[derive(Default)]
struct Options {
    /// `receive_only = ["c"]` for `docs`.
    receive_only_c: bool,
    /// `(file name, text)` of a `*.cedar` file applied with the spec.
    policy: Option<(&'static str, &'static str)>,
    /// A `delete_guard` table for `docs` on `a`.
    guard_on_a: Option<&'static str>,
    /// A `delete_guard` table for `docs` on `b`.
    guard_on_b: Option<&'static str>,
}

/// Three daemons that know each other's addresses.
struct Trio {
    devices: [Device; 3],
    daemons: [Option<Daemon>; 3],
    /// What `device key` printed on `b` and `c` before enrollment.
    entries: [String; 2],
}

impl Trio {
    fn start(options: Options) -> Trio {
        let devices = [Device::new("a"), Device::new("b"), Device::new("c")];
        let [a, b, c] = &devices;
        a.write_config(None, &[], None);
        let root = a.init(7);
        let (_, a_endpoint) = a.key();

        // B and C make their own keys at first start; then every device learns the others'
        // addresses, which take effect at a restart.
        let mut entries = Vec::new();
        for device in [b, c] {
            device.write_config(None, &[(&a_endpoint, a.port)], Some(&root));
            let daemon = device.start();
            assert!(device.ok(&["status"]).contains("waiting for enrollment"));
            entries.push(device.ok(&["device", "key"]));
            daemon.stop();
        }
        let endpoint = |entry: &str| quoted(entry, "endpoint_id");
        let (b_endpoint, c_endpoint) = (endpoint(&entries[0]), endpoint(&entries[1]));
        let a_peer = (a_endpoint.as_str(), a.port);
        let b_peer = (b_endpoint.as_str(), b.port);
        let c_peer = (c_endpoint.as_str(), c.port);
        b.write_config(None, &[a_peer, c_peer], Some(&root));
        c.write_config(None, &[a_peer, b_peer], Some(&root));
        let mut daemons = [None, Some(b.start()), Some(c.start())];

        a.write_config(None, &[b_peer, c_peer], Some(&root));
        if let Some(guard) = options.guard_on_a {
            fs::create_dir_all(a.folder("docs").join(".syncroh")).unwrap();
            a.append_config(&format!(
                "\n[[folder]]\nid = \"docs\"\npath = {:?}\ndelete_guard = {guard}\n",
                a.folder("docs").to_str().unwrap()
            ));
        }
        daemons[0] = Some(a.start());
        if options.guard_on_a.is_none() {
            a.ok(&["folder", "add", "docs", a.folder("docs").to_str().unwrap()]);
        }

        let spec = a.path("spec");
        let spec_arg = spec.to_str().unwrap();
        a.ok(&["cluster", "export", spec_arg]);
        let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
        for entry in &entries {
            text += &format!("\n{entry}");
        }
        text += "\n[[folder]]\nid = \"docs\"\ndevices = [\"a\", \"b\", \"c\"]\n";
        if options.receive_only_c {
            text += "receive_only = [\"c\"]\n";
        }
        fs::write(spec.join("cluster.toml"), text).unwrap();
        if let Some((name, policy)) = options.policy {
            fs::write(spec.join(name), policy).unwrap();
        }
        let diff = a.ok(&["cluster", "diff", spec_arg]);
        assert!(diff.contains("+ device b"), "diff: {diff}");
        assert!(diff.contains("+ device c"), "diff: {diff}");
        a.ok(&["cluster", "apply", spec_arg]);

        for device in [b, c] {
            wait_until(&format!("{} is enrolled", device.name), || {
                !device.ok(&["status"]).contains("waiting for enrollment")
            });
            if let Some(guard) = options.guard_on_b.filter(|_| device.name == "b") {
                // Through the config file, which the daemon reloads when it changes.
                fs::create_dir_all(device.folder("docs")).unwrap();
                device.append_config(&format!(
                    "\n[[folder]]\nid = \"docs\"\npath = {:?}\ndelete_guard = {guard}\n",
                    device.folder("docs").to_str().unwrap()
                ));
                wait_until("b's folder runs", || {
                    device
                        .ok(&["folder", "list"])
                        .contains("folder docs running")
                });
            } else {
                device.ok(&[
                    "folder",
                    "add",
                    "docs",
                    device.folder("docs").to_str().unwrap(),
                ]);
            }
        }
        Trio {
            devices,
            daemons,
            entries: [entries.remove(0), entries.remove(0)],
        }
    }

    fn a(&self) -> &Device {
        &self.devices[0]
    }

    fn b(&self) -> &Device {
        &self.devices[1]
    }

    fn c(&self) -> &Device {
        &self.devices[2]
    }

    fn daemon(&self, index: usize) -> &Daemon {
        self.daemons[index].as_ref().unwrap()
    }
}

fn file(device: &Device, relative: &str) -> PathBuf {
    device.folder("docs").join(relative)
}

fn write(device: &Device, relative: &str, text: &str) {
    let path = file(device, relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn has(device: &Device, relative: &str, text: &str) -> bool {
    fs::read(file(device, relative)).is_ok_and(|bytes| bytes == text.as_bytes())
}

/// `syncroh sync`: the device has scanned, pulled from every connected peer and finished
/// the steps and fetches that led to.
fn sync(device: &Device) {
    let out = device.ok(&["sync"]);
    assert!(out.ends_with("synced\n"), "{} sync: {out}", device.name);
}

/// Syncs `sender`, then each receiver, which then holds whatever `sender` sent it.
fn sync_from(sender: &Device, receivers: &[&Device]) {
    sync(sender);
    for receiver in receivers {
        sync(receiver);
    }
}

fn assert_has(device: &Device, relative: &str, text: &str) {
    assert!(
        has(device, relative, text),
        "{} lacks {relative} = {text:?}",
        device.name
    );
}

fn assert_absent(device: &Device, relative: &str) {
    assert!(
        !file(device, relative).exists(),
        "{relative} reached {}",
        device.name
    );
}

fn wait_for(device: &Device, relative: &str, text: &str) {
    wait_until(
        &format!("{} has {relative} = {text:?}", device.name),
        || has(device, relative, text),
    );
}

/// The names of the conflict copies of `stem` at the folder root.
fn conflict_copies(device: &Device, stem: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(device.folder("docs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(&format!("{stem}.syncroh-conflict-")))
        .collect();
    names.sort();
    names
}

fn set_mtime(path: &Path, ago: Duration) {
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - ago)
        .unwrap();
}

/// B and C each print their `[[device]]` entry with `device key`, the admin pastes them into
/// `cluster.toml` and applies, and both join with no secret moved: every device then lists all
/// three, runs the same spec, and each new device's key is the one it made itself.
#[test]
fn headless_enrollment_through_cluster_toml() {
    let trio = Trio::start(Options::default());
    for (device, entry) in [(trio.b(), &trio.entries[0]), (trio.c(), &trio.entries[1])] {
        assert!(entry.starts_with("[[device]]\nname = "), "entry: {entry}");
        assert_eq!(&device.ok(&["device", "key"]), entry);
        assert!(!device.path("words.txt").exists());
    }
    let head = |device: &Device| field(&device.ok(&["cluster", "status"]), "cluster ").to_owned();
    for device in &trio.devices {
        wait_until(&format!("{} lists all three devices", device.name), || {
            let list = device.ok(&["device", "list"]);
            ["a ", "b ", "c "]
                .iter()
                .all(|name| list.lines().any(|line| line.starts_with(name)))
        });
        wait_until(&format!("{} runs a's spec", device.name), || {
            head(device) == head(trio.a())
        });
    }
}

/// An edit on A reaches B and C, and an edit on C flows back to A and B.
#[test]
fn two_way_sync() {
    let trio = Trio::start(Options::default());
    write(trio.a(), "from-a.txt", "written on a");
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    assert_has(trio.b(), "from-a.txt", "written on a");
    assert_has(trio.c(), "from-a.txt", "written on a");

    write(trio.c(), "from-a.txt", "edited on c");
    write(trio.c(), "sub/from-c.txt", "written on c");
    sync_from(trio.c(), &[trio.a(), trio.b()]);
    for device in [trio.a(), trio.b()] {
        assert_has(device, "from-a.txt", "edited on c");
        assert_has(device, "sub/from-c.txt", "written on c");
    }
}

/// A and B edit the same file while B is offline. When B comes back, every device holds A's
/// newer edit and one conflict copy of B's, under the same deterministic name (decisions 3, 58,
/// 64).
#[test]
fn concurrent_edits_make_one_conflict_copy() {
    let mut trio = Trio::start(Options::default());
    write(trio.a(), "notes.txt", "base");
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    for device in &trio.devices[1..] {
        assert_has(device, "notes.txt", "base");
    }

    trio.daemons[1].take().unwrap().stop();
    write(trio.b(), "notes.txt", "b's older edit");
    set_mtime(&file(trio.b(), "notes.txt"), Duration::from_secs(120));
    write(trio.a(), "notes.txt", "a's newer edit, the winner");
    set_mtime(&file(trio.a(), "notes.txt"), Duration::from_secs(60));
    sync_from(trio.a(), &[trio.c()]);
    assert_has(trio.c(), "notes.txt", "a's newer edit, the winner");
    trio.daemons[1] = Some(trio.b().start());

    for device in &trio.devices {
        wait_until(&format!("{} has one conflict copy", device.name), || {
            conflict_copies(device, "notes").len() == 1
                && has(device, "notes.txt", "a's newer edit, the winner")
        });
    }
    let copies = conflict_copies(trio.a(), "notes");
    let copy = &copies[0];
    assert!(copy.ends_with(".txt"), "copy: {copy}");
    for device in &trio.devices {
        assert_eq!(&conflict_copies(device, "notes"), &copies);
        wait_for(device, copy, "b's older edit");
        wait_until(&format!("{} lists the copy", device.name), || {
            device
                .ok(&["conflict", "list"])
                .contains(&format!("docs {copy}"))
        });
    }
}

/// Deleting most of a folder on A trips its delete guard: the folder pauses and B and C keep
/// every file. `folder resume` on A confirms, and the deletes then reach B and C.
#[test]
fn delete_guard_pauses_until_resume() {
    let trio = Trio::start(Options {
        guard_on_a: Some("{ percent = 50, min_files = 3 }"),
        ..Options::default()
    });
    let names: Vec<String> = (0..6).map(|n| format!("file{n}.txt")).collect();
    for name in &names {
        write(trio.a(), name, name);
    }
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    for device in &trio.devices[1..] {
        for name in &names {
            assert_has(device, name, name);
        }
    }

    for name in &names[1..] {
        fs::remove_file(file(trio.a(), name)).unwrap();
    }
    let refused = trio.a().fails(&["sync"]);
    assert!(
        refused.contains("not synced: folder docs paused: the delete guard holds local deletes"),
        "{refused}"
    );
    sync(trio.b());
    sync(trio.c());
    let list = trio.a().ok(&["folder", "list"]);
    assert!(
        list.contains("folder docs paused: the delete guard holds local deletes")
            && list.contains(" held-deletes=5"),
        "{list}"
    );
    let status = trio.a().ok(&["status", "-v"]);
    assert!(
        status.contains(
            "5 deletes held by the delete guard; confirm with `syncroh folder resume docs` or \
             undo with `syncroh folder reject docs`"
        ),
        "{status}"
    );
    for device in &trio.devices[1..] {
        for name in &names {
            assert!(has(device, name, name), "{name} left {}", device.name);
        }
    }

    trio.a().ok(&["folder", "resume", "docs"]);
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    for device in &trio.devices[1..] {
        for name in &names[1..] {
            assert_absent(device, name);
        }
        assert_has(device, &names[0], &names[0]);
    }
    assert!(
        trio.a()
            .ok(&["folder", "list"])
            .contains("folder docs running")
    );
}

/// Two ways out of a delete guard pause besides confirming: putting the files back lifts the
/// pause by itself, and `folder reject` brings deleted files back from the other devices.
#[test]
fn delete_guard_pause_lifts_or_is_rejected() {
    let trio = Trio::start(Options {
        guard_on_a: Some("{ percent = 50, min_files = 3 }"),
        ..Options::default()
    });
    let names: Vec<String> = (0..6).map(|n| format!("file{n}.txt")).collect();
    for name in &names {
        write(trio.a(), name, name);
    }
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    let paused = |device: &Device| device.ok(&["folder", "list"]).contains("paused");

    for name in &names[1..] {
        fs::remove_file(file(trio.a(), name)).unwrap();
    }
    wait_until("A pauses", || paused(trio.a()));
    for name in &names[1..] {
        write(trio.a(), name, name);
    }
    wait_until("A's pause lifts", || !paused(trio.a()));
    sync_from(trio.a(), &[trio.b(), trio.c()]);

    for name in &names[1..] {
        fs::remove_file(file(trio.a(), name)).unwrap();
    }
    wait_until("A pauses again", || paused(trio.a()));
    trio.a().ok(&["folder", "reject", "docs"]);
    sync(trio.a());
    for device in &trio.devices {
        for name in &names {
            assert_has(device, name, name);
        }
    }
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    for device in &trio.devices[1..] {
        for name in &names {
            assert_has(device, name, name);
        }
    }
}

/// A deletes most of `docs`; B's delete guard holds the incoming deletes. `folder reject` on
/// B keeps B's files and sends them back, so A has them again.
#[test]
fn rejecting_incoming_deletes_sends_the_files_back() {
    let trio = Trio::start(Options {
        guard_on_b: Some("{ percent = 50, min_files = 3 }"),
        ..Options::default()
    });
    let names: Vec<String> = (0..6).map(|n| format!("file{n}.txt")).collect();
    for name in &names {
        write(trio.a(), name, name);
    }
    sync_from(trio.a(), &[trio.b(), trio.c()]);

    for name in &names[1..] {
        fs::remove_file(file(trio.a(), name)).unwrap();
    }
    sync(trio.a());
    wait_until("B pauses", || {
        trio.b()
            .ok(&["folder", "list"])
            .contains("paused: the delete guard holds incoming deletes")
    });
    for name in &names {
        assert_has(trio.b(), name, name);
    }
    trio.b().ok(&["folder", "reject", "docs"]);
    sync(trio.b());
    sync_from(trio.b(), &[trio.a(), trio.c()]);
    for device in &trio.devices {
        for name in &names {
            assert_has(device, name, name);
        }
    }
}

/// C is receive-only for `docs`: its local edits reach neither A nor B, while it still
/// receives A's edits (decision 47).
#[test]
fn receive_only_edits_are_not_accepted() {
    let trio = Trio::start(Options {
        receive_only_c: true,
        ..Options::default()
    });
    write(trio.a(), "shared.txt", "from a");
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    for device in &trio.devices[1..] {
        assert_has(device, "shared.txt", "from a");
    }

    write(trio.c(), "shared.txt", "changed on c");
    write(trio.c(), "new-on-c.txt", "made on c");
    sync(trio.c());
    write(trio.a(), "later.txt", "a's later edit");
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    assert_has(trio.b(), "later.txt", "a's later edit");
    assert_has(trio.c(), "later.txt", "a's later edit");
    for device in [trio.a(), trio.b()] {
        assert_absent(device, "new-on-c.txt");
        assert!(has(device, "shared.txt", "from a"), "on {}", device.name);
    }
    let status = trio.c().ok(&["status", "-v"]);
    assert!(status.contains(" not-sent=2"), "{status}");
    assert!(
        status.contains("2 local edits not sent: this device may not write them"),
        "{status}"
    );
}

/// `status` lists what this device could not store, and why, until it can (decision 18).
#[cfg(unix)]
#[test]
fn status_lists_a_file_that_could_not_be_stored() {
    use std::os::unix::fs::PermissionsExt;
    let trio = Trio::start(Options::default());
    write(trio.a(), "locked/old.txt", "old");
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    assert_has(trio.b(), "locked/old.txt", "old");
    let locked = file(trio.b(), "locked");
    let allow = |mode| fs::set_permissions(&locked, fs::Permissions::from_mode(mode)).unwrap();
    allow(0o500);
    if fs::write(locked.join("root-writes-anywhere"), "").is_ok() {
        return;
    }
    write(trio.a(), "locked/new.txt", "new");
    sync(trio.a());
    wait_until("B lists the file", || {
        trio.b().ok(&["status"]).contains(" not-stored=1")
    });
    let status = trio.b().ok(&["status", "-v"]);
    assert!(
        status.contains("1 file not stored on this device: Permission denied"),
        "{status}"
    );
    assert!(status.contains("    locked/new.txt"), "{status}");
    allow(0o700);
    sync(trio.b());
    assert_has(trio.b(), "locked/new.txt", "new");
    let status = trio.b().ok(&["status"]);
    assert!(!status.contains("not-stored"), "{status}");
}

/// After the admin removes B, B's later edits reach neither A nor C, and A refuses B's
/// connections, while A and C keep syncing.
#[test]
fn revoked_device_is_refused() {
    let trio = Trio::start(Options::default());
    write(trio.a(), "before.txt", "before");
    sync_from(trio.a(), &[trio.b(), trio.c()]);
    for device in &trio.devices[1..] {
        assert_has(device, "before.txt", "before");
    }

    trio.a().ok(&["device", "remove", "b"]);
    for device in [trio.a(), trio.c()] {
        wait_until(&format!("{} no longer lists b", device.name), || {
            !device
                .ok(&["device", "list"])
                .lines()
                .any(|line| line.starts_with("b "))
        });
    }
    wait_until("a drops b's connection", || {
        !trio.a().ok(&["status"]).contains("peers: b") && !trio.a().ok(&["status"]).contains(", b")
    });

    write(trio.b(), "after.txt", "b after removal");
    sync(trio.b());
    write(trio.a(), "marker.txt", "a after removal");
    sync_from(trio.a(), &[trio.c()]);
    assert_has(trio.c(), "marker.txt", "a after removal");
    wait_until("a refuses b's connection", || {
        trio.daemon(0).log().contains("incoming connection refused")
    });
    for device in [trio.a(), trio.c()] {
        assert_absent(device, "after.txt");
    }
}

/// A `*.cedar` rule forbids B to write under `secret/`: A and C refuse that write and still
/// accept B's other writes.
#[test]
fn user_forbid_policy_is_enforced() {
    let trio = Trio::start(Options {
        policy: Some((
            "no-secrets-from-b.cedar",
            "forbid (principal, action == Action::\"Write\", resource in Folder::\"docs\")\n  \
             when { principal.name == \"b\" && context.path like \"secret/*\" };\n",
        )),
        ..Options::default()
    });
    write(trio.b(), "secret/plan.txt", "b's secret");
    write(trio.b(), "public.txt", "b's public note");
    sync_from(trio.b(), &[trio.a(), trio.c()]);
    for device in [trio.a(), trio.c()] {
        assert_has(device, "public.txt", "b's public note");
        assert_absent(device, "secret/plan.txt");
    }
}
