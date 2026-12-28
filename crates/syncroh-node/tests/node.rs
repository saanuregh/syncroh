// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine end to end: real nodes on tempdirs over in-process iroh endpoints, the plan's
//! task 12 tests.

mod node_support;

use std::time::Duration;

use node_support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_sync_folder() {
    let (a, b) = (Device::new("a", 11), Device::new("b", 12));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);

    a.write("photos", "trip/hello.txt", b"hello from a");
    sync(&node_a).await;
    sync(&node_b).await;
    assert_eq!(
        b.read("photos", "trip/hello.txt").as_deref(),
        Some(&b"hello from a"[..])
    );
    let path = NfcPath::parse("trip/hello.txt").unwrap();
    let entry = node_b.index_entry("photos", &path).await.unwrap().unwrap();
    assert_eq!(entry.record.content, Some(blake3_of(b"hello from a")));

    b.write("photos", "trip/hello.txt", b"edited on b, and longer");
    sync(&node_b).await;
    sync(&node_a).await;
    assert_eq!(
        a.read("photos", "trip/hello.txt").as_deref(),
        Some(&b"edited on b, and longer"[..])
    );
    let entry = node_a.index_entry("photos", &path).await.unwrap().unwrap();
    assert_eq!(
        entry.record.content,
        Some(blake3_of(b"edited on b, and longer"))
    );

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_once_returns_when_idle() {
    let (a, b) = (Device::new("a", 21), Device::new("b", 22));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);

    let files: Vec<(String, Vec<u8>)> = (0..25)
        .map(|i| {
            (
                format!("dir{}/file{i}.bin", i % 4),
                vec![i as u8; 1000 + i * 7919],
            )
        })
        .collect();
    for (path, bytes) in &files {
        a.write("photos", path, bytes);
    }
    sync(&node_a).await;
    sync(&node_b).await;

    // Nothing is checked later: sync_once returned only once B had everything.
    for (path, bytes) in &files {
        assert_eq!(b.read("photos", path).as_ref(), Some(bytes), "{path}");
    }
    // On Windows the watcher can report the files B just wrote after sync_once returned.
    #[cfg(windows)]
    while node_b.status().await.unwrap().folders[0].busy {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let status = node_b.status().await.unwrap();
    assert_eq!(status.device, b.fp());
    assert_eq!(
        status
            .peers
            .iter()
            .map(|peer| peer.device)
            .collect::<Vec<_>>(),
        vec![a.fp()]
    );
    let folder = &status.folders[0];
    assert_eq!(folder.state, FolderState::Running);
    assert!(!folder.busy, "{folder:?}");
    assert_eq!(folder.pending_fetches, 0);

    // With nothing to do it returns again.
    sync(&node_b).await;
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loose_key_permissions_refused() {
    let a = Device::new("a", 31);
    let cluster = Cluster::new(&[&a], &[]);
    a.write_config(&cluster.root_fp(), &[]);
    set_mode(&a.key_path(), 0o644);
    let error = a.start(&cluster).await.err().unwrap();
    assert!(
        matches!(
            &error,
            NodeError::Keys(KeyError::LoosePermissions { mode: 0o644, .. })
        ),
        "{error:?}"
    );

    // The same check holds for a key_file, such as a secret manager's.
    let c = Device::without_key("c", 32);
    let key_file = c.dir.path().join("secret.key");
    keys::write_key_file(&key_file, &Seed::from_bytes(&c.seed)).unwrap();
    set_mode(&key_file, 0o640);
    let extra = format!("key_file = {:?}", key_file.to_str().unwrap());
    let cluster = Cluster::new(&[&c], &[]);
    std::fs::write(
        c.config_path(),
        c.config_text(&cluster.root_fp(), &[], &extra),
    )
    .unwrap();
    let error = c.start(&cluster).await.err().unwrap();
    assert!(
        matches!(
            &error,
            NodeError::Keys(KeyError::LoosePermissions { mode: 0o640, .. })
        ),
        "{error:?}"
    );

    set_mode(&key_file, 0o600);
    let node = c.start(&cluster).await.unwrap();
    assert_eq!(node.device(), c.fp());
    assert_eq!(
        node.status().await.unwrap().key_backend,
        KeyBackend::KeyFile
    );
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_key_in_recorded_backend_is_error() {
    // First start creates the key in the file backend and records it.
    let a = Device::without_key("a", 0);
    let cluster = Cluster::new(&[], &[]);
    a.write_config(&cluster.root_fp(), &[]);
    let node = a.start(&cluster).await.unwrap();
    let device = node.device();
    assert!(a.key_path().exists());
    assert_eq!(node.status().await.unwrap().key_backend, KeyBackend::File);
    node.stop().await.unwrap();

    // The key is gone: a hard error, and no new identity appears.
    let key_copy = a.dir.path().join("key-copy");
    std::fs::rename(a.key_path(), &key_copy).unwrap();
    let error = a.start(&cluster).await.err().unwrap();
    assert!(
        matches!(
            &error,
            NodeError::Keys(KeyError::Missing {
                backend: KeyBackend::File,
                ..
            })
        ),
        "{error:?}"
    );
    assert!(!a.key_path().exists());

    // Pointing the config at a key_file instead is a backend switch, also refused.
    set_mode(&key_copy, 0o600);
    let extra = format!("key_file = {:?}", key_copy.to_str().unwrap());
    std::fs::write(
        a.config_path(),
        a.config_text(&cluster.root_fp(), &[], &extra),
    )
    .unwrap();
    let error = a.start(&cluster).await.err().unwrap();
    assert!(
        matches!(
            &error,
            NodeError::Keys(KeyError::BackendChanged {
                recorded: KeyBackend::File,
                configured: KeyBackend::KeyFile,
            })
        ),
        "{error:?}"
    );

    // Restored to its recorded backend, the same identity starts again.
    std::fs::rename(&key_copy, a.key_path()).unwrap();
    a.write_config(&cluster.root_fp(), &[]);
    let node = a.start(&cluster).await.unwrap();
    assert_eq!(node.device(), device);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_reload_adds_folder() {
    let (a, b) = (Device::new("a", 41), Device::new("b", 42));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b]), ("docs", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos", "docs"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    a.write("docs", "readme.txt", b"shared notes");
    sync(&node_a).await;
    sync(&node_b).await;
    assert_eq!(b.read("docs", "readme.txt"), None);

    // B's config gains `docs` and a new delete guard for `photos`, edited outside the node.
    let mut text = b.config_text(&cluster.root_fp(), &["photos", "docs"], "");
    text = text.replacen(
        "id = \"photos\"\n",
        "id = \"photos\"\ndelete_guard = { percent = 90, min_files = 5, window_s = 60 }\n",
        1,
    );
    std::fs::write(b.config_path(), text).unwrap();
    let outcome = node_b.reload().await.unwrap();
    assert_eq!(
        outcome,
        ReloadOutcome {
            added: vec!["docs".to_owned()],
            restarted: vec!["photos".to_owned()],
            ..ReloadOutcome::default()
        }
    );

    sync(&node_b).await;
    assert_eq!(
        b.read("docs", "readme.txt").as_deref(),
        Some(&b"shared notes"[..])
    );
    let status = node_b.status().await.unwrap();
    let ids: Vec<_> = status.folders.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["docs", "photos"]);
    assert!(
        status
            .folders
            .iter()
            .all(|f| f.state == FolderState::Running)
    );

    // A changed ignore list applies in place.
    let text = std::fs::read_to_string(b.config_path()).unwrap().replacen(
        "id = \"docs\"\n",
        "id = \"docs\"\nignore = [\"*.tmp\"]\n",
        1,
    );
    std::fs::write(b.config_path(), text).unwrap();
    let outcome = node_b.reload().await.unwrap();
    assert_eq!(outcome.ignore_changed, ["docs"]);
    assert!(outcome.restarted.is_empty());

    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_config_edit_refused() {
    let a = Device::new("a", 51);
    let cluster = Cluster::new(&[&a], &[]);
    a.write_config(&cluster.root_fp(), &[]);
    let node = a.start(&cluster).await.unwrap();

    // An unmanaged config is edited in place and keeps its comments.
    let docs = a.dir.path().join("docs");
    let mut folder = FolderConfig::new("docs", &docs);
    folder.ignore = vec!["*.tmp".to_owned()];
    let outcome = node.add_folder(folder).await.unwrap();
    assert_eq!(outcome.added, ["docs"]);
    assert!(docs.join(".syncroh").is_dir());
    let text = std::fs::read_to_string(a.config_path()).unwrap();
    assert!(text.starts_with("# written by the node tests\n"), "{text}");
    let config = syncroh_node::config::Config::load(&a.config_path()).unwrap();
    assert_eq!(config.folders[0].ignore, ["*.tmp"]);

    // A read-only config is managed declaratively: edits are refused and nothing changes.
    set_mode(&a.config_path(), 0o444);
    let error = node.remove_folder("docs").await.err().unwrap();
    assert!(
        matches!(&error, NodeError::Config(ConfigError::Managed { .. })),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("managed declaratively"),
        "{error}"
    );
    let error = node
        .add_folder(FolderConfig::new("music", a.dir.path().join("music")))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, NodeError::Config(ConfigError::Managed { .. })),
        "{error:?}"
    );
    assert_eq!(std::fs::read_to_string(a.config_path()).unwrap(), text);
    let status = node.status().await.unwrap();
    assert_eq!(status.folders.len(), 1);

    set_mode(&a.config_path(), 0o644);
    node.stop().await.unwrap();
}

/// iOS runs no watcher: a change waits for a scan, which `sync_once` starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_watcher_a_change_waits_for_sync_once() {
    let a = Device::new("a", 90);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    a.write("photos", "first.txt", b"found by the scan at start");
    a.start(&cluster).await.unwrap().stop().await.unwrap();
    let node = a
        .launch_watching(WatchSettings {
            watcher: false,
            debounce: Duration::from_millis(50),
            ..WatchSettings::default()
        })
        .await
        .unwrap();
    let indexed = async |name: &str| {
        let path = NfcPath::parse(name).unwrap();
        node.index_entry("photos", &path).await.unwrap().is_some()
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    while !indexed("first.txt").await {
        assert!(tokio::time::Instant::now() < deadline, "no scan at start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    a.write("photos", "later.txt", b"later");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!indexed("later.txt").await);
    sync(&node).await;
    assert!(indexed("later.txt").await);
    node.stop().await.unwrap();
}
