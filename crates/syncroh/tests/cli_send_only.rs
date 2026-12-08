// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A send-only device through the CLI (plan M2 decisions 19 and 20): it keeps its version of
//! the folder, `status` lists what differs, and `folder override` pushes its version.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::fs;
use std::path::PathBuf;

use cli_support::*;

fn file(device: &Device, relative: &str) -> PathBuf {
    device.folder("docs").join(relative)
}

fn write(device: &Device, relative: &str, text: &str) {
    fs::write(file(device, relative), text).unwrap();
}

fn has(device: &Device, relative: &str, text: &str) -> bool {
    fs::read(file(device, relative)).is_ok_and(|bytes| bytes == text.as_bytes())
}

fn sync(device: &Device) {
    let out = device.ok(&["sync"]);
    assert!(out.ends_with("synced\n"), "{} sync: {out}", device.name);
}

#[test]
fn send_only_device_keeps_its_version_until_override() {
    let pair = Pair::start();
    let (a, b) = (&pair.a, &pair.b);
    write(a, "shared.txt", "from a");
    sync(a);
    wait_until("b has a's file", || {
        sync(b);
        has(b, "shared.txt", "from a")
    });

    let spec = a.path("spec");
    let spec_arg = spec.to_str().unwrap();
    a.ok(&["cluster", "export", spec_arg, "--force"]);
    let text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    let members = "devices = [\"a\", \"b\"]\n";
    assert!(text.contains(members), "{text}");
    let text = text.replace(members, &format!("{members}send_only = [\"a\"]\n"));
    fs::write(spec.join("cluster.toml"), text).unwrap();
    let diff = a.ok(&["cluster", "diff", spec_arg]);
    assert!(
        diff.contains("~ folder docs send_only [] -> [\"a\"]"),
        "{diff}"
    );
    assert!(diff.contains("~ min_version 1 -> 2"), "{diff}");
    // The version gate waits until b has connected with protocol 2.
    wait_until("a applies the send-only spec", || {
        a.run(&["cluster", "apply", spec_arg]).status.success()
    });
    let refused = b.fails(&["folder", "override", "docs"]);
    assert!(refused.contains("not send-only"), "{refused}");

    write(b, "shared.txt", "from b");
    write(b, "new-on-b.txt", "made on b");
    sync(b);
    wait_until("a holds b's edits back", || {
        sync(a);
        a.ok(&["status"]).contains(" out-of-sync=2")
    });
    assert!(has(a, "shared.txt", "from a"));
    assert!(!file(a, "new-on-b.txt").exists());
    let status = a.ok(&["status", "-v"]);
    assert!(
        status.contains(
            "2 paths differ from the cluster; this send-only device keeps its version; push it \
             with `syncroh folder override docs`"
        ),
        "{status}"
    );
    assert!(status.contains("    new-on-b.txt"), "{status}");
    // a never acknowledges what it holds, so b's compaction waits on it, and b says why.
    wait_until("b names a as send-only in compaction waits", || {
        sync(b);
        b.ok(&["status", "-v"])
            .contains("compaction waits on a (send-only: until it overrides or catches up)")
    });

    let pushed = a.ok(&["folder", "override", "docs"]);
    assert!(
        pushed.contains("pushing this device's version of folder docs"),
        "{pushed}"
    );
    wait_until("b takes a's version", || {
        sync(a);
        sync(b);
        has(b, "shared.txt", "from a") && !file(b, "new-on-b.txt").exists()
    });
    let status = a.ok(&["status"]);
    assert!(!status.contains("out-of-sync"), "{status}");
    let trash = b.ok(&["trash", "list", "docs"]);
    assert!(trash.contains("shared.txt"), "{trash}");
}
