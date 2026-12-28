// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Engine regressions from the full deep review: startup with a broken policy, identical
//! content at several paths, retries of files that keep changing.

mod node_support;

use iroh::endpoint::{ConnectionError, Endpoint, presets::Empty};
use iroh::{RelayMode, SecretKey};
use node_support::*;
use syncroh_node::protocol::ALPN;
use syncroh_node::syncroh_core::spec::PolicyFile;
use syncroh_node::transport::{close_code, crypto_provider, quic_transport_config};

/// Regression: a stored spec whose Cedar does not load kept the daemon from starting; it now
/// starts denying everything, as after a log change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_starts_when_the_spec_policy_does_not_load() {
    let a = Device::new("a", 101);
    let mut cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    let mut next = spec(
        cluster.log.head(),
        &[a.member()],
        &[("photos", &["a"])],
        &[],
    );
    next.policies.push(PolicyFile {
        name: "broken.cedar".to_owned(),
        source: "forbid (principal, action, resource)\n".to_owned(),
    });
    cluster.log.apply(next, &cluster.root).unwrap();
    a.write_config(&cluster.root_fp(), &["photos"]);

    let node = a.start(&cluster).await.expect("the node starts");
    let status = node.status().await.unwrap();
    assert_eq!(status.folders.len(), 1);
    node.stop().await.unwrap();
}

/// Regression: an unenrolled device ran every setup anyone opened, each waiting on an
/// unauthenticated peer; past a few at once, new ones are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unenrolled_device_refuses_setups_beyond_the_limit() {
    let a = Device::new("a", 102);
    let n = Device::without_key("n", 0);
    let cluster = Cluster::new(&[&a], &[]);
    n.write_config(&cluster.root_fp(), &[]);
    let node_n = n.launch().await.unwrap();
    let endpoint = Endpoint::builder(Empty)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .secret_key(SecretKey::from_bytes(&[9; 32]))
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    // Each opens the setup stream with half a frame header, so its setup waits for a hello.
    let stall = || async {
        let conn = endpoint
            .connect(node_n.endpoint().addr(), ALPN)
            .await
            .unwrap();
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send.write_all(&[0, 0]).await.unwrap();
        (conn, send, recv)
    };
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(stall().await);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // Refused as soon as the TLS handshake is done, maybe before the stream opens.
    let refused = endpoint
        .connect(node_n.endpoint().addr(), ALPN)
        .await
        .unwrap();
    if let Ok((mut send, _recv)) = refused.open_bi().await {
        let _ = send.write_all(&[0, 0]).await;
    }
    let closed = tokio::time::timeout(std::time::Duration::from_secs(10), refused.closed())
        .await
        .expect("the setup past the limit is refused at once");
    match closed {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code.into_inner() as u32, close_code::PROTOCOL);
            assert!(String::from_utf8_lossy(&close.reason).contains("too many"));
        }
        other => panic!("expected an application close, got {other:?}"),
    }
    for (conn, _, _) in &held {
        assert!(conn.close_reason().is_none(), "a held setup was closed");
    }
    drop(held);
    endpoint.close().await;
    node_n.stop().await.unwrap();
}

/// Regression: each replace step consumed the one fetched content file, so of five identical
/// files only one landed (the rest waited for the hourly rescan). The content file goes once
/// every step used it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identical_content_at_several_paths_all_lands() {
    let (a, b) = (Device::new("a", 103), Device::new("b", 104));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    for index in 0..5 {
        a.write("photos", &format!("copy{index}.txt"), b"the same bytes");
    }
    a.write("photos", "bin/tool", b"the same bytes");
    #[cfg(unix)]
    set_mode(&a.folder("photos").join("bin/tool"), 0o755);
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    sync(&node_a).await;
    sync(&node_b).await;

    for index in 0..5 {
        let name = format!("copy{index}.txt");
        assert_eq!(
            b.read("photos", &name).as_deref(),
            Some(&b"the same bytes"[..]),
            "{name}"
        );
    }
    assert_eq!(
        b.read("photos", "bin/tool").as_deref(),
        Some(&b"the same bytes"[..])
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tool = std::fs::metadata(b.folder("photos").join("bin/tool")).unwrap();
        assert_ne!(tool.permissions().mode() & 0o100, 0);
        let copy = std::fs::metadata(b.folder("photos").join("copy0.txt")).unwrap();
        assert_eq!(copy.permissions().mode() & 0o100, 0);
    }
    let tmp = b.folder("photos").join(".syncroh/tmp");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left: Vec<String> = std::fs::read_dir(&tmp)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("content-") || name.starts_with("stage-"))
            .collect();
        if left.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "left in tmp: {left:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

/// Regression: once every member answered that it does not hold the content, the fetch
/// paused quietly forever; the planner now gets `ApplyFailed` for the path, so a step waiting
/// on content gone everywhere is decided instead of waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetch_every_member_lacks_fails_its_step() {
    let (a, b) = (Device::new("a", 105), Device::new("b", 106));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    a.write("photos", "lost.txt", b"published, then gone");
    // a never notices the change below: no watcher event and no hourly scan in time.
    let quiet = WatchSettings {
        debounce: std::time::Duration::from_secs(3600),
        full_rescan_every: std::time::Duration::from_secs(3600),
        ..WatchSettings::default()
    };
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    store.put_log_entries(&cluster.entries()).unwrap();
    drop(store);
    let node_a = a.launch_watching(quiet).await.unwrap();
    sync(&node_a).await;
    // The published content is gone from a's disk, and so is its outboard, so a answers
    // that it does not hold it.
    a.write("photos", "lost.txt", b"something else, longer than before");
    let outboard = a
        .folder("photos")
        .join(".syncroh/outboard")
        .join(hex_of(&blake3_of(b"published, then gone")));
    std::fs::remove_file(outboard).unwrap();

    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    sync(&node_b).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let status = node_b.status().await.unwrap();
        let folder = &status.folders[0];
        if folder.pending_fetches == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the fetch kept waiting: {folder:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(b.read("photos", "lost.txt").is_none());
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
