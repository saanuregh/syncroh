// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Engine regressions from the task 12 review, and headless enrollment.

mod node_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::RelayMode;
use iroh::endpoint::{ConnectionError, Endpoint, presets::Empty};
use node_support::*;
use syncroh_node::protocol::{
    ALPN, Message, Party, Role, Transcript, Version, read_frame, sign_hello, write_frame,
};
use syncroh_node::syncroh_core::planner::{PauseReason, PlannerState};
use syncroh_node::transport::{close_code, crypto_provider, quic_transport_config};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_state_reset_keeps_clone_stop() {
    let a = Device::new("a", 71);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    // The first run binds the folder's directory to it; only a bound folder restores a state.
    a.start(&cluster).await.unwrap().stop().await.unwrap();
    {
        let store = Store::open(a.state_dir().join("index.redb")).unwrap();
        let stale = PlannerState {
            epoch: store.epoch().unwrap() - 1,
            next_seq: 7,
            progress: Vec::new(),
            entries: Vec::new(),
            unsent: Vec::new(),
            pending: Vec::new(),
            resyncing: false,
            issued: Vec::new(),
            cloned_identity: true,
            cloned_authors: Vec::new(),
            guard: Default::default(),
            held_local_deletes: Vec::new(),
            resync_paths: Vec::new(),
            refused_batches: Vec::new(),
            copy_waits: Vec::new(),
            out_of_sync: Vec::new(),
            uncommitted: Vec::new(),
            bases: Vec::new(),
            own_records: Vec::new(),
            sources: Vec::new(),
        };
        store.save_folder_state("photos", &stale).unwrap();
    }
    for _ in 0..2 {
        let node = a.start(&cluster).await.unwrap();
        let status = node.status().await.unwrap();
        assert_eq!(
            status.folders[0].state,
            FolderState::Paused(PauseReason::ClonedIdentity)
        );
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_once_returns_while_a_file_keeps_changing() {
    let a = Device::new("a", 72);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let big = a.folder("photos").join("big.bin");
    std::fs::write(&big, vec![7u8; 16 * 1024 * 1024]).unwrap();
    let node = a.start(&cluster).await.unwrap();

    let running = Arc::new(AtomicBool::new(true));
    let writer = {
        let (running, big) = (running.clone(), big.clone());
        std::thread::spawn(move || {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().append(true).open(big).unwrap();
            while running.load(Ordering::Relaxed) {
                file.write_all(&[1u8; 4096]).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        })
    };
    let report = tokio::time::timeout(WAIT, node.sync_once())
        .await
        .expect("sync_once returned while the file kept changing")
        .unwrap();
    running.store(false, Ordering::Relaxed);
    writer.join().unwrap();
    for (folder, path) in &report.still_changing {
        assert_eq!((folder.as_str(), path.as_str()), ("photos", "big.bin"));
    }
    node.stop().await.unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_key_file_refused_without_hanging() {
    let c = Device::without_key("c", 73);
    let fifo = c.dir.path().join("key.fifo");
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
    let cluster = Cluster::new(&[&c], &[]);
    let extra = format!("key_file = {:?}", fifo.to_str().unwrap());
    std::fs::write(
        c.config_path(),
        c.config_text(&cluster.root_fp(), &[], &extra),
    )
    .unwrap();
    let started = tokio::time::timeout(std::time::Duration::from_secs(10), c.start(&cluster))
        .await
        .expect("start returned instead of blocking on the FIFO");
    let error = started.err().unwrap();
    assert!(
        matches!(&error, NodeError::Keys(KeyError::NotAFile { .. })),
        "{error:?}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_state_dir_is_tightened() {
    let a = Device::new("a", 74);
    set_mode(&a.state_dir(), 0o755);
    let cluster = Cluster::new(&[&a], &[]);
    a.write_config(&cluster.root_fp(), &[]);
    let node = a.start(&cluster).await.unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(a.state_dir())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_folder_validates_before_creating_anything() {
    let a = Device::new("a", 75);
    let cluster = Cluster::new(&[&a], &[]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let node = a.start(&cluster).await.unwrap();
    let before = std::fs::read_to_string(a.config_path()).unwrap();

    let taken = a.dir.path().join("elsewhere");
    let error = node
        .add_folder(FolderConfig::new("photos", &taken))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, NodeError::Config(ConfigError::FolderExists { .. })),
        "{error:?}"
    );
    assert!(!taken.exists());

    let error = node
        .add_folder(FolderConfig::new("rel", "relative/dir"))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, NodeError::Config(ConfigError::Invalid { .. })),
        "{error:?}"
    );

    #[cfg(unix)]
    let raw: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(b"not-utf8-\xff");
    #[cfg(windows)]
    let raw: std::ffi::OsString = std::os::windows::ffi::OsStringExt::from_wide(&[0x61, 0xD800]);
    let odd = a.dir.path().join(raw);
    let error = node
        .add_folder(FolderConfig::new("odd", &odd))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, NodeError::Config(ConfigError::Invalid { .. })),
        "{error:?}"
    );
    assert!(!odd.exists());
    assert_eq!(std::fs::read_to_string(a.config_path()).unwrap(), before);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unenrolled_node_is_enrolled_by_an_admin_then_syncs() {
    let a = Device::new("a", 81);
    let n = Device::without_key("n", 0);
    let cluster = Cluster::with_admins(1, &[a.member()], &[("photos", &["a"])], &[("a", &a)]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    n.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let node_n = n.launch().await.unwrap();
    let status = node_n.status().await.unwrap();
    assert!(!status.enrolled);
    assert!(status.folders.is_empty());
    introduce(&a, &node_a, &n, &node_n);

    // The admin adds the new device by its key and endpoint, and shares the folder with it.
    let head = node_a.log().await.unwrap().head();
    let next = spec(
        head,
        &[a.member(), member_of("n", &node_n)],
        &[("photos", &["a", "n"])],
        &["a"],
    );
    node_a.apply_spec(next).await.unwrap();
    wait_until_enrolled(&node_n).await;

    a.write("photos", "welcome.txt", b"hello new device");
    sync(&node_a).await;
    sync(&node_n).await;
    assert_eq!(
        n.read("photos", "welcome.txt").as_deref(),
        Some(&b"hello new device"[..])
    );
    assert_eq!(
        node_n.log().await.unwrap().head(),
        node_a.log().await.unwrap().head()
    );
    node_a.stop().await.unwrap();
    node_n.stop().await.unwrap();
}

/// Only the unenrolled device knows where the admin is (its `[network.addresses]`), as behind
/// a stateful firewall with relays off: it dials the admin with the enrolling dialer's hello,
/// is enrolled, and syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unenrolled_node_dials_the_admin_to_enroll() {
    let (a, n) = (Device::new("a", 83), Device::new("n", 84));
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), n.member()],
        &[("photos", &["a", "n"])],
        &[("a", &a)],
    );
    a.write_config(&cluster.root_fp(), &["photos"]);
    let node_a = a.start(&cluster).await.unwrap();
    let port = node_a
        .endpoint()
        .addr()
        .ip_addrs()
        .find(|addr| addr.is_ipv4())
        .expect("a binds an IPv4 address")
        .port();
    let text = n.config_text(&cluster.root_fp(), &["photos"], "")
        + &format!(
            "\n[network.addresses]\n{:?} = [\"127.0.0.1:{port}\"]\n",
            node_a.endpoint_id().to_string()
        );
    std::fs::write(n.config_path(), text).unwrap();
    let node_n = n.launch().await.unwrap();
    wait_until_enrolled(&node_n).await;
    assert_eq!(
        node_n.log().await.unwrap().head(),
        node_a.log().await.unwrap().head()
    );

    a.write("photos", "welcome.txt", b"hello new device");
    sync(&node_a).await;
    sync(&node_n).await;
    assert_eq!(
        n.read("photos", "welcome.txt").as_deref(),
        Some(&b"hello new device"[..])
    );
    node_a.stop().await.unwrap();
    node_n.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_with_a_log_from_another_root_is_refused() {
    let n = Device::without_key("n", 0);
    let pinned = Cluster::new(&[], &[]);
    n.write_config(&pinned.root_fp(), &[]);
    let node_n = n.launch().await.unwrap();

    // The dialer signs its hello for the pinned root but brings another root's log, which
    // lists both devices.
    let dialer = Device::new("d", 82);
    let other = Cluster::with_admins(2, &[dialer.member(), member_of("n", &node_n)], &[], &[]);
    let code = raw_enrollment(&node_n, &dialer, &pinned.root_fp(), &other.entries()).await;
    assert_eq!(code, Some(close_code::LOG_REJECTED));
    assert!(!node_n.status().await.unwrap().enrolled);
    assert!(node_n.log().await.is_err(), "nothing was stored");
    node_n.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_with_a_log_that_omits_this_device_is_refused() {
    let n = Device::without_key("n", 0);
    let dialer = Device::new("d", 83);
    let cluster = Cluster::with_admins(1, &[dialer.member()], &[], &[]);
    n.write_config(&cluster.root_fp(), &[]);
    let node_n = n.launch().await.unwrap();

    let code = raw_enrollment(&node_n, &dialer, &cluster.root_fp(), &cluster.entries()).await;
    assert_eq!(code, Some(close_code::NOT_ENROLLED));
    assert!(!node_n.status().await.unwrap().enrolled);
    assert!(node_n.log().await.is_err(), "nothing was stored");

    // A log that lists this device but not the dialer is refused too.
    let other = Device::new("o", 84);
    let without_dialer =
        Cluster::with_admins(1, &[other.member(), member_of("n", &node_n)], &[], &[]);
    let code = raw_enrollment(
        &node_n,
        &dialer,
        &cluster.root_fp(),
        &without_dialer.entries(),
    )
    .await;
    assert_eq!(code, Some(close_code::NOT_ENROLLED));
    assert!(node_n.log().await.is_err(), "nothing was stored");
    node_n.stop().await.unwrap();
}

/// B and C know only A's address, a star: B's edit reaches C through A, which relays B's
/// batch (decision 51) and serves the content it fetched itself. C neither reconnects nor
/// pulls after the edit, so only the relay can bring it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_cross_a_star_through_the_hub() {
    let (a, b, c) = (
        Device::new("a", 71),
        Device::new("b", 72),
        Device::new("c", 73),
    );
    let cluster = Cluster::new(&[&a, &b, &c], &[("docs", &[&a, &b, &c])]);
    for device in [&a, &b, &c] {
        device.write_config(&cluster.root_fp(), &["docs"]);
    }
    let node_a = a.start(&cluster).await.unwrap();
    let node_b = b.start(&cluster).await.unwrap();
    let node_c = c.start(&cluster).await.unwrap();
    introduce(&a, &node_a, &b, &node_b);
    introduce(&a, &node_a, &c, &node_c);
    for node in [&node_b, &node_c] {
        wait_until_connected(node, &a.fp()).await;
        sync(node).await;
    }

    b.write("docs", "from-b.txt", b"written on b");
    sync(&node_b).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while c.read("docs", "from-b.txt").as_deref() != Some(&b"written on b"[..]) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "b's edit did not reach c through a"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let peers = node_c.status().await.unwrap().peers;
    assert!(
        peers.iter().all(|peer| peer.device != b.fp()),
        "c met b directly"
    );

    for node in [node_a, node_b, node_c] {
        node.stop().await.unwrap();
    }
}

/// Stopping a node while its initial full scan is still hashing files must release the store
/// before `Node::stop` returns, so an immediate reopen does not fail with `DatabaseAlreadyOpen`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_releases_store_while_initial_scan_runs() {
    let a = Device::new("a", 85);
    let cluster = Cluster::new(&[&a], &[("docs", &[&a])]);
    a.write_config(&cluster.root_fp(), &["docs"]);
    // Large enough that the initial full scan's blocking hash is still running when `stop` runs.
    a.write("docs", "big.bin", &vec![0x5a; 16 * 1024 * 1024]);
    let node = a.start(&cluster).await.unwrap();
    node.stop().await.unwrap();
    let store = Store::open(a.state_dir().join("index.redb")).unwrap();
    drop(store);
}

async fn wait_until_connected(node: &Node, peer: &Fingerprint) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let peers = node.status().await.unwrap().peers;
        if peers.iter().any(|connected| connected.device == *peer) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "not connected in time"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn wait_until_enrolled(node: &Node) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !node.status().await.unwrap().enrolled {
        assert!(
            tokio::time::Instant::now() < deadline,
            "not enrolled in time"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Dials `target` as `dialer` and runs the dialer's side of setup by hand, offering
/// `entries` as its log; returns the close code `target` ended the connection with.
async fn raw_enrollment(
    target: &Node,
    dialer: &Device,
    root: &Fingerprint,
    entries: &[Entry],
) -> Option<u32> {
    let keys = dialer.keys();
    let key = keys.signing_key().unwrap();
    let endpoint = Endpoint::builder(Empty)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .secret_key(keys.endpoint_secret().unwrap())
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    let conn = endpoint
        .connect(target.endpoint().addr(), ALPN)
        .await
        .unwrap();
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, ALPN, b"")
        .unwrap();
    let transcript = Transcript {
        exporter,
        dialer: Party {
            endpoint_id: *endpoint.id().as_bytes(),
            device: key.public().fingerprint(),
        },
        acceptor: Party {
            endpoint_id: *target.endpoint_id().as_bytes(),
            device: target.device(),
        },
        cluster_id: *root,
    };
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let hello = sign_hello(&key, &transcript, Role::Dialer, Version::CURRENT).unwrap();
    write_frame(&mut send, &Message::Hello(hello))
        .await
        .unwrap();
    let Some(Message::Hello(_)) = read_frame(&mut recv).await.unwrap() else {
        panic!("expected the enrolling device's hello");
    };
    let heads = vec![entries.last().unwrap().hash().unwrap()];
    let _ = write_frame(&mut send, &Message::LogHeads { heads }).await;
    let _ = read_frame(&mut recv).await;
    let _ = write_frame(&mut send, &Message::LogRequest { have: None }).await;
    let _ = read_frame(&mut recv).await;
    let raw = entries
        .iter()
        .map(|entry| entry.to_bytes().unwrap())
        .collect();
    let _ = write_frame(&mut send, &Message::LogEntries { entries: raw }).await;
    let _ = write_frame(&mut send, &Message::LogEnd).await;
    let closed = tokio::time::timeout(WAIT, conn.closed()).await.unwrap();
    endpoint.close().await;
    match closed {
        ConnectionError::ApplicationClosed(close) => Some(close.error_code.into_inner() as u32),
        _ => None,
    }
}
