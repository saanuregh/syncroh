// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Regressions from the task 11 review: membership enforced for the life of a session, one
//! batch request in flight, one session per device; and from the product fix pass: outboard
//! rebuilds only for the recorded file.

// Needs folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod protocol_support;

use protocol_support::*;

#[tokio::test]
async fn removed_peer_is_closed_without_reconnecting() {
    let (a, b, c) = (
        Device::new("a", 2),
        Device::new("b", 3),
        Device::new("c", 4),
    );
    let mut cluster = Cluster::new(&[&a, &b, &c], &[("photos", &[&a, &b, &c])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let mut node_b = node(&b, root, &entries).await;
    let node_c = node(&c, root, &entries).await;
    let (b_to_c, _c_side) = tokio::join!(node_b.connect(&c, &node_c), node_c.accept_one());
    let b_to_c = b_to_c.unwrap();
    let (a_to_b, _b_side) = tokio::join!(node_a.connect(&b, &node_b), node_b.accept_one());
    let a_to_b = a_to_b.unwrap();

    // c stores a spec update without a and takes it in; b hears of it over its live session.
    let removal = cluster.update(&[&b, &c], &[("photos", &[&b, &c])]);
    node_c.store.put_log_entry(&removal).unwrap();
    assert!(node_c.transport.reload_log().await.unwrap());

    match node_b
        .event_where(|event| matches!(event, SessionEvent::LogChanged { .. }))
        .await
    {
        SessionEvent::LogChanged { spec } => assert!(!spec.devices.contains_key(&a.fp())),
        _ => unreachable!(),
    }
    let a_fp = a.fp();
    node_b
        .event_where(
            |event| matches!(event, SessionEvent::PeerDisconnected { peer, .. } if *peer == a_fp),
        )
        .await;
    let closed = tokio::time::timeout(WAIT, a_to_b.closed()).await.unwrap();
    assert_eq!(close_code_from(closed), Some(close_code::NOT_ENROLLED));
    assert_eq!(node_b.store.log_entries().unwrap(), cluster.entries());

    // a is refused from now on, and b's session with c stayed up throughout.
    let (dial, accept) = tokio::join!(node_a.connect(&b, &node_b), node_b.accept_one());
    assert!(
        matches!(accept, Err(SessionError::NotEnrolled(_))),
        "{accept:?}"
    );
    assert_eq!(
        close_code_of(&dial.unwrap_err()),
        Some(close_code::NOT_ENROLLED)
    );
    let still_open = tokio::time::timeout(Duration::from_millis(200), b_to_c.closed()).await;
    assert!(
        still_open.is_err(),
        "the session with c ended: {still_open:?}"
    );
}

#[tokio::test]
async fn one_batch_request_in_flight() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let mut node_b = node(&b, root, &entries).await;
    node_a.store.put_batch(&batch(&a, &root, "photos")).unwrap();
    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();

    let request = BatchRequest {
        folder: "photos".to_owned(),
        seen: Default::default(),
    };
    session.request_batches(&request).unwrap();
    assert!(matches!(
        session.request_batches(&request),
        Err(SessionError::RequestPending)
    ));
    node_b
        .event_where(|event| matches!(event, SessionEvent::BatchesDone { .. }))
        .await;
    session.request_batches(&request).unwrap();
    node_b
        .event_where(|event| matches!(event, SessionEvent::BatchesDone { .. }))
        .await;
}

#[tokio::test]
async fn new_session_replaces_old() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let mut node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;

    let (first, _accept) = tokio::join!(node_a.connect(&b, &node_b), node_b.accept_one());
    let first = first.unwrap();
    let (second, _accept) = tokio::join!(node_a.connect(&b, &node_b), node_b.accept_one());
    let second = second.unwrap();
    let closed = tokio::time::timeout(WAIT, first.closed()).await.unwrap();
    assert!(
        matches!(&closed, ConnectionError::LocallyClosed)
            || close_code_from(closed) == Some(close_code::REPLACED)
    );
    // Whichever side closed it, the node can tell the device is still reachable.
    assert!(first.replaced());
    assert!(!second.replaced());

    // The second session works. Whether a saw the first one end before or after the second
    // was registered, its events leave b connected.
    let request = BatchRequest {
        folder: "photos".to_owned(),
        seen: Default::default(),
    };
    second.request_batches(&request).unwrap();
    let mut connected = 0i32;
    loop {
        match node_a.next_event().await {
            SessionEvent::PeerConnected { .. } => connected += 1,
            SessionEvent::PeerDisconnected { .. } => connected -= 1,
            SessionEvent::BatchesDone { .. } => break,
            _ => {}
        }
    }
    assert!(connected >= 1, "b reported as disconnected");
}

/// A served file whose outboard is missing gets one rebuilt from the file, but only while the
/// file still has its record's size and mtime and holds the content; a stale file is refused
/// as not found and leaves no outboard behind for whatever it holds now.
#[tokio::test]
async fn missing_outboards_are_rebuilt_only_for_the_recorded_file() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;
    let request = node_a.share("photo.jpg", &vec![7u8; 300_000]);
    let outboard = |content: &[u8; 32]| {
        let hex: String = content.iter().map(|byte| format!("{byte:02x}")).collect();
        node_a.folder.root().join(".syncroh/outboard").join(hex)
    };
    std::fs::remove_file(outboard(&request.content)).unwrap();

    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    session.request_blocks("photos", &request).await.unwrap();
    assert!(outboard(&request.content).exists(), "rebuilt from the file");

    // Same size and mtime as the record, other bytes: hashed once, refused, nothing stored.
    std::fs::remove_file(outboard(&request.content)).unwrap();
    let file = node_a.folder.root().join("photo.jpg");
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    let other = vec![8u8; 300_000];
    std::fs::write(&file, &other).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    for _ in 0..2 {
        let refused = session.request_blocks("photos", &request).await;
        assert!(
            matches!(
                refused,
                Err(TransferError::Refused(BlocksRefusal::NotFound))
            ),
            "{refused:?}"
        );
    }
    assert!(!outboard(&request.content).exists());
    assert!(!outboard(blake3::hash(&other).as_bytes()).exists());

    // Another size: refused without hashing.
    std::fs::write(&file, b"short").unwrap();
    let refused = session.request_blocks("photos", &request).await;
    assert!(
        matches!(
            refused,
            Err(TransferError::Refused(BlocksRefusal::NotFound))
        ),
        "{refused:?}"
    );
    assert!(!outboard(blake3::hash(b"short").as_bytes()).exists());
}

/// Regression: a batch by an author the policy lets neither write nor delete in the folder
/// was stored, reported and relayed; it must be dropped before the store.
#[tokio::test]
async fn batch_by_an_author_who_may_not_change_the_folder_is_not_stored() {
    let (a, b, c) = (
        Device::new("a", 2),
        Device::new("b", 3),
        Device::new("c", 4),
    );
    // c is in the cluster but not a member of `photos`, so it may not write there.
    let cluster = Cluster::new(&[&a, &b, &c], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let mut node_b = node(&b, root, &entries).await;
    let (dial, accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let _b_side = dial.unwrap();
    let a_side = accept.unwrap();

    let foreign = batch(&c, &root, "photos");
    let own = batch(&a, &root, "photos");
    a_side.send_batch(foreign.clone()).unwrap();
    a_side.send_batch(own.clone()).unwrap();
    match node_b
        .event_where(|event| matches!(event, SessionEvent::RemoteBatch { .. }))
        .await
    {
        SessionEvent::RemoteBatch { batch, .. } => assert_eq!(batch, own),
        _ => unreachable!(),
    }
    assert!(
        node_b
            .store
            .batches_from("photos", &c.fp(), foreign.epoch, 0, 10)
            .unwrap()
            .is_empty()
    );
}

/// Regression: log entries a device took in while setting up a session were pushed only to
/// sessions registered at that moment, so the session being set up never heard of them.
/// Three devices set up two sessions at once, many times; the third always converges.
#[tokio::test]
async fn log_learned_during_setup_reaches_the_new_session() {
    let (a, b, c) = (
        Device::new("a", 2),
        Device::new("b", 3),
        Device::new("c", 4),
    );
    for _ in 0..5 {
        let mut cluster = Cluster::new(&[&a, &b, &c], &[("photos", &[&a, &b, &c])]);
        let old = cluster.entries();
        cluster.update(&[&a, &b, &c], &[("photos", &[&a, &b, &c]), ("docs", &[&a])]);
        let root = cluster.root_fp();
        let node_a = node(&a, root, &cluster.entries()).await;
        let node_b = node(&b, root, &old).await;
        let mut node_c = node(&c, root, &old).await;
        let (c_to_b, b_from_c, b_to_a, a_from_b) = tokio::join!(
            node_c.connect(&b, &node_b),
            node_b.accept_one(),
            node_b.connect(&a, &node_a),
            node_a.accept_one(),
        );
        let _sessions = (
            c_to_b.unwrap(),
            b_from_c.unwrap(),
            b_to_a.unwrap(),
            a_from_b.unwrap(),
        );
        node_c
            .event_where(|event| {
                matches!(event, SessionEvent::LogChanged { spec } if spec.folders.contains_key("docs"))
            })
            .await;
        assert_eq!(node_c.store.log_entries().unwrap(), cluster.entries());
    }
}

/// A cancelled fetch drops what an interrupted attempt kept: the part file goes, and the next
/// fetch of the same content starts from the beginning.
#[tokio::test]
async fn cancelled_fetch_drops_its_progress_and_part_file() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;
    let bytes: Vec<u8> = (0..4 * MIB as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let request = node_a.share("video.mp4", &bytes);
    let on_disk = node_a.folder.root().join("video.mp4");
    let mut damaged = bytes.clone();
    damaged[2 * MIB + 10] ^= 0xff;
    std::fs::write(&on_disk, &damaged).unwrap();
    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    assert!(session.request_blocks("photos", &request).await.is_err());
    let tmp = node_b.folder.root().join(".syncroh/tmp");
    let parts = || {
        std::fs::read_dir(&tmp)
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("part-")
            })
            .count()
    };
    assert_eq!(parts(), 1);

    node_b.transport.cancel_fetch("photos", request.content);
    let deadline = tokio::time::Instant::now() + WAIT;
    while parts() > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the part file stayed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    std::fs::write(&on_disk, &bytes).unwrap();
    let fetched = session.request_blocks("photos", &request).await.unwrap();
    assert_eq!(
        fetched,
        Fetched {
            resumed_from: 0,
            reused: 0
        }
    );
    assert!(node_b.folder.has_content(&request.content).unwrap());
}
