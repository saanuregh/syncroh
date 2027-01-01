// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A file this device cannot store is on every status until it can (decision 18).
#![cfg(unix)]

mod node_support;
mod ui_support;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use node_support::*;
use syncroh_node::api::{self, Command, Health, NeedKind, Overview, Reply};
use ui_support::*;

async fn overview(served: &Served) -> Overview {
    let socket = served.socket.clone();
    let reply = tokio::task::spawn_blocking(move || api::call(&socket, Command::Overview));
    match reply.await.unwrap().unwrap() {
        Reply::Overview(overview) => overview,
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_cannot_be_stored_needs_the_user_until_it_can() {
    let (a, b) = (Device::new("a", 151), Device::new("b", 152));
    let (cluster, served, photos) = admin_with_ui(&a, &b).await;
    let (node_b, b_photos) = peer(&a, &served.node, &b, &cluster).await;
    fs::create_dir(b_photos.join("locked")).unwrap();
    fs::write(b_photos.join("locked/old.txt"), "old").unwrap();
    sync(&node_b).await;
    sync(&served.node).await;
    let locked = photos.join("locked");
    fs::set_permissions(&locked, Permissions::from_mode(0o500)).unwrap();
    if fs::write(locked.join("root-writes-anywhere"), "").is_ok() {
        return;
    }

    fs::write(b_photos.join("locked/new.txt"), "new").unwrap();
    sync(&node_b).await;
    eventually("the file is reported", async || {
        !overview(&served).await.needs.is_empty()
    })
    .await;
    let now = overview(&served).await;
    let why = "1 file not stored here. locked/new.txt could not be stored: Permission denied";
    assert_eq!(now.needs.len(), 1, "{now:?}");
    let need = &now.needs[0];
    assert_eq!(need.kind, NeedKind::NotStored);
    assert!(need.text.starts_with(why), "{need:?}");
    assert_eq!(now.state.health, Health::NeedsYou);
    assert_eq!(now.folders[0].state.label, "1 not stored");

    // The link a phone opens for it leads to the folder's page, which lists the file.
    let url = served.login_url(&need.page()).await.unwrap();
    let mut client = Client::new(served.addr());
    let signed_in = client.get(&url[url.find("/login").unwrap()..]).await;
    assert_eq!(signed_in.header("location"), Some("/folders/photos"));
    client.cookie = session_cookie(&signed_in);
    let page = client.get("/folders/photos").await.body;
    assert!(page.contains("<li>locked/new.txt</li>"), "{page}");
    assert!(page.contains("Permission denied"), "{page}");

    fs::set_permissions(&locked, Permissions::from_mode(0o700)).unwrap();
    sync(&served.node).await;
    assert_eq!(fs::read_to_string(locked.join("new.txt")).unwrap(), "new");
    let now = overview(&served).await;
    assert!(now.needs.is_empty(), "{now:?}");
    node_b.stop().await.unwrap();
    served.stop().await;
}
