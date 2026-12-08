// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The README's two-machine quick start, command for command: the second device prints its
//! own entry, the first adds it to the spec and shares the folder with `folder share`; the
//! spec exported before the share is then stale.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod cli_support;

use std::fs;

use cli_support::*;

#[test]
fn readme_quick_start_syncs_a_shared_folder() {
    let (laptop, nas) = (Device::new("laptop"), Device::new("nas"));
    laptop.write_config(None, &[], None);
    let root = laptop.init(7);
    let (_, laptop_endpoint) = laptop.key();
    nas.write_config(None, &[(&laptop_endpoint, laptop.port)], Some(&root));
    let _laptop_daemon = laptop.start();
    let _nas_daemon = nas.start();

    let photos = laptop.folder("photos");
    fs::create_dir_all(&photos).unwrap();
    fs::write(photos.join("beach.jpg"), b"sand").unwrap();
    laptop.ok(&["folder", "add", "photos", photos.to_str().unwrap()]);

    let spec = laptop.path("spec");
    laptop.ok(&["cluster", "export", spec.to_str().unwrap()]);
    let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
    text += "\n";
    text += &nas.ok(&["device", "key"]);
    fs::write(spec.join("cluster.toml"), text).unwrap();
    laptop.ok(&["cluster", "diff", spec.to_str().unwrap()]);
    laptop.ok(&["cluster", "apply", spec.to_str().unwrap()]);
    laptop.ok(&["folder", "share", "photos", "nas"]);

    wait_until("nas is enrolled", || {
        !nas.ok(&["status"]).contains("waiting for enrollment")
    });
    nas.ok(&[
        "folder",
        "add",
        "photos",
        nas.folder("photos").to_str().unwrap(),
    ]);
    wait_until("beach.jpg reaches nas", || {
        fs::read(nas.folder("photos").join("beach.jpg")).is_ok_and(|data| data == b"sand")
    });
    let status = laptop.ok(&["status"]);
    assert!(!status.contains("not-sent"), "{status}");

    // `spec/` predates the share. Diffing it again would undo the share, so diff warns and
    // keeps its base, and apply refuses; `--rebase` records the head for an intended undo.
    let refused = laptop.fails(&["cluster", "diff", spec.to_str().unwrap()]);
    assert!(refused.contains("export the spec again"), "{refused}");
    let warned = String::from_utf8(
        laptop
            .run(&["cluster", "diff", spec.to_str().unwrap()])
            .stdout,
    )
    .unwrap();
    assert!(
        warned.contains("applying it undoes them:\n  - folder photos"),
        "{warned}"
    );
    let refused = laptop.fails(&["cluster", "apply", spec.to_str().unwrap()]);
    assert!(!refused.is_empty());
    assert!(laptop.ok(&["status"]).contains("with nas"));
    laptop.ok(&["cluster", "diff", "--rebase", spec.to_str().unwrap()]);
}
