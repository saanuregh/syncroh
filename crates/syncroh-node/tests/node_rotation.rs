// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A leaked old root after a rotation (plan M2 decision 8): the node evaluates the stored log
//! from its pin at every start, so re-pinning and restarting turns the thief's entries inert.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use node_support::*;

fn root_key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), "root").unwrap()
}

fn signed(parent: LogHash, body: EntryBody, keys: &[&SigningKey]) -> Entry {
    let mut entry = Entry::new(parent, body);
    for key in keys {
        entry.sign(key).unwrap();
    }
    entry
}

fn rotation(parent: LogHash, old: &SigningKey, new: &SigningKey) -> Entry {
    let body = EntryBody::RootRotate {
        new_root: new.public(),
    };
    signed(parent, body, &[old, new])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repinned_node_ignores_a_leaked_old_root_after_restart() {
    let a = Device::new("a", 11);
    let cluster = Cluster::with_admins(1, &[a.member()], &[("photos", &["a"])], &[("a", &a)]);
    let base = cluster.log.head();
    let (r1, r2) = (root_key(20), root_key(21));
    let real = rotation(base, &cluster.root, &r1);
    let revoke = signed(
        base,
        EntryBody::AdminRevoke { device: a.fp() },
        &[&cluster.root],
    );
    let stolen = rotation(revoke.hash().unwrap(), &cluster.root, &r2);
    let mut entries = cluster.entries();
    entries.extend([real.clone(), revoke, stolen]);
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&entries).unwrap();
    drop(store);

    a.write_config(&cluster.root_fp(), &["photos"]);
    let node = a.launch().await.unwrap();
    let log = node.log().await.unwrap();
    assert!(log.competing_rotations());
    assert!(log.fork().is_some());
    node.stop().await.unwrap();

    a.write_config(&r1.public().fingerprint(), &["photos"]);
    let node = a.launch().await.unwrap();
    let log = node.log().await.unwrap();
    assert!(!log.competing_rotations());
    assert!(log.fork().is_none());
    assert_eq!(log.head(), real.hash().unwrap());
    assert!(log.current_spec().admins.contains(&a.fp()));
    let mut next = log.head_spec();
    next.folders.clear();
    node.apply_spec(next).await.unwrap();
    node.stop().await.unwrap();
}
