// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compaction end to end (plan M2 decisions 2 and 3): `a` edits and deletes, `b` and `c`
//! acknowledge, and `a` compacts its history into a base; a fourth device that enrolls
//! afterwards gets exactly the current files.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::collections::BTreeSet;
use std::fs;

use cli_support::*;

/// More than `COMPACT_MIN_RECORDS` (256) of `a`'s records get superseded.
const FILES: usize = 300;
const DELETED: [usize; 2] = [3, 7];

fn name(index: usize) -> String {
    format!("f{index:03}.txt")
}

fn sync(device: &Device) {
    let out = device.ok(&["sync"]);
    assert!(out.ends_with("synced\n"), "{} sync: {out}", device.name);
}

/// Every file in the device's `docs` folder outside `.syncroh`, with its text.
fn files(device: &Device) -> BTreeSet<(String, String)> {
    fs::read_dir(device.folder("docs"))
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let text = fs::read_to_string(entry.path()).ok()?;
            (name != ".syncroh").then_some((name, text))
        })
        .collect()
}

/// A device with its own key, configured to dial `a`, and the `[[device]]` entry for it.
fn keyed(a: &Device, name: &str, root: &str) -> (Device, String) {
    let device = Device::new(name);
    let key_file = device.path("device.key");
    let keygen = a.ok(&[
        "device",
        "keygen",
        key_file.to_str().unwrap(),
        "--name",
        name,
    ]);
    let (_, a_endpoint) = a.key();
    device.write_config(Some(&key_file), &[(&a_endpoint, a.port)], Some(root));
    let entry = format!(
        "\n[[device]]\nname = {name:?}\nfingerprint = {:?}\nendpoint_id = {:?}\n",
        quoted(&keygen, "fingerprint"),
        quoted(&keygen, "endpoint_id")
    );
    (device, entry)
}

#[test]
fn compaction_prunes_deletes_and_a_new_device_gets_the_current_files() {
    let a = Device::new("a");
    a.write_config(None, &[], None);
    let root = a.init(7);
    let daemon_a = a.start();
    a.ok(&["folder", "add", "docs", a.folder("docs").to_str().unwrap()]);
    let (b, b_entry) = keyed(&a, "b", &root);
    let (c, c_entry) = keyed(&a, "c", &root);
    let _daemon_b = b.start();
    let _daemon_c = c.start();

    let spec = a.path("spec");
    let spec_arg = spec.to_str().unwrap();
    a.ok(&["cluster", "export", spec_arg]);
    let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    text += &b_entry;
    text += &c_entry;
    text += "\n[[folder]]\nid = \"docs\"\ndevices = [\"a\", \"b\", \"c\"]\n";
    fs::write(spec.join("cluster.toml"), &text).unwrap();
    a.ok(&["cluster", "apply", spec_arg]);
    for device in [&b, &c] {
        wait_until(&format!("{} is enrolled", device.name), || {
            !device.ok(&["status"]).contains("waiting for enrollment")
        });
        device.ok(&[
            "folder",
            "add",
            "docs",
            device.folder("docs").to_str().unwrap(),
        ]);
    }

    for index in 0..FILES {
        fs::write(a.folder("docs").join(name(index)), "first").unwrap();
    }
    sync(&a);
    for index in 0..FILES {
        fs::write(a.folder("docs").join(name(index)), "second").unwrap();
    }
    for index in DELETED {
        fs::remove_file(a.folder("docs").join(name(index))).unwrap();
    }
    sync(&a);
    let current: BTreeSet<(String, String)> = (0..FILES)
        .filter(|index| !DELETED.contains(index))
        .map(|index| (name(index), "second".to_owned()))
        .collect();
    // `sync` on the receivers while they still write fetched files: a scan that started
    // before a write must not count the file as deleted.
    wait_until("b and c hold a's current files", || {
        for device in [&a, &b, &c] {
            sync(device);
        }
        files(&b) == current && files(&c) == current
    });
    wait_until("a compacts once b and c acknowledged its history", || {
        for device in [&b, &c, &a] {
            sync(device);
        }
        daemon_a.log().contains("Compacted")
    });
    // Right after, `a` waits for b and c to acknowledge its new epoch, the base.
    wait_until("b and c acknowledge a's base", || {
        for device in [&b, &c, &a] {
            sync(device);
        }
        !a.ok(&["status", "-v"]).contains("compaction waits on")
    });

    // A fourth device enrolls after the compaction: it gets a's base, never the replaced
    // history, and ends with exactly the current files.
    let (d, d_entry) = keyed(&a, "d", &root);
    let _daemon_d = d.start();
    a.ok(&["cluster", "export", spec_arg, "--force"]);
    let text = fs::read_to_string(spec.join("cluster.toml"))
        .unwrap()
        .replace(
            "devices = [\"a\", \"b\", \"c\"]",
            "devices = [\"a\", \"b\", \"c\", \"d\"]",
        )
        + &d_entry;
    fs::write(spec.join("cluster.toml"), &text).unwrap();
    a.ok(&["cluster", "apply", spec_arg]);
    wait_until("d is enrolled", || {
        !d.ok(&["status"]).contains("waiting for enrollment")
    });
    d.ok(&["folder", "add", "docs", d.folder("docs").to_str().unwrap()]);
    wait_until("d holds the current files", || {
        for device in [&a, &b, &c] {
            sync(device);
        }
        files(&d) == current
    });
    sync(&d);
    let trash = d.ok(&["trash", "list", "docs"]);
    assert!(!trash.contains(&name(DELETED[0])), "{trash}");
    for device in [&a, &b, &c, &d] {
        assert_eq!(files(device), current, "{}", device.name);
    }
}
