// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Protocol behaviour between in-process nodes: the plan's task 11 tests, and version
//! negotiation and the outboard messages of `syncroh/3` (M4 task 4).

// Needs folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod protocol_support;

use protocol_support::*;
use syncroh_node::protocol::FrameError;

#[tokio::test]
async fn connection_requires_enrolled_device() {
    let (a, b, stranger) = (
        Device::new("a", 2),
        Device::new("b", 3),
        Device::new("c", 4),
    );
    let imposter = b.imposter(5);
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let mut node_a = node(&a, root, &entries).await;
    node_a.store.put_batch(&batch(&a, &root, "photos")).unwrap();

    // An EndpointId the spec does not list is refused after the TLS handshake.
    let mut node_c = node(&stranger, root, &entries).await;
    let (dial, accept) = tokio::join!(node_c.connect(&a, &node_a), node_a.accept_one());
    assert!(
        matches!(accept, Err(SessionError::NotEnrolled(_))),
        "{accept:?}"
    );
    assert_eq!(
        close_code_of(&dial.unwrap_err()),
        Some(close_code::NOT_ENROLLED)
    );

    // A listed EndpointId with another device key fails the hello, dialing and accepting.
    let mut node_x = node(&imposter, root, &entries).await;
    let (dial, accept) = tokio::join!(node_x.connect(&a, &node_a), node_a.accept_one());
    assert!(
        matches!(
            accept,
            Err(SessionError::Hello(HelloError::WrongDevice { .. }))
        ),
        "{accept:?}"
    );
    assert_eq!(
        close_code_of(&dial.unwrap_err()),
        Some(close_code::HELLO_REJECTED)
    );
    // Dialing it, a's hello fails first on the imposter's side: a signed for b's device.
    let (dial, accept) = tokio::join!(node_a.connect(&b, &node_x), node_x.accept_one());
    assert!(
        matches!(
            accept,
            Err(SessionError::Hello(HelloError::BadSignature(_)))
        ),
        "{accept:?}"
    );
    assert_eq!(
        close_code_of(&dial.unwrap_err()),
        Some(close_code::HELLO_REJECTED)
    );

    // Nothing moved: no session, no log or index data on either side.
    assert!(node_a.no_event() && node_c.no_event() && node_x.no_event());
    assert!(node_c.store.batch_epochs("photos").unwrap().is_empty());
    assert!(node_x.store.batch_epochs("photos").unwrap().is_empty());
}

#[tokio::test]
async fn hello_rejects_reflected_transcript() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let root = cluster.root_fp();
    let transcript = Transcript {
        exporter: [9; 32],
        dialer: Party {
            endpoint_id: a.endpoint_id(),
            device: a.fp(),
        },
        acceptor: Party {
            endpoint_id: b.endpoint_id(),
            device: b.fp(),
        },
        cluster_id: root,
    };
    let hello = sign_hello(&b.key, &transcript, Role::Acceptor, Version::CURRENT).unwrap();
    verify_hello(&hello, &transcript, Role::Acceptor, Version::CURRENT).unwrap();
    // Taken as the dialer's (the role flipped) or with the endpoints swapped, it fails.
    assert!(matches!(
        verify_hello(&hello, &transcript, Role::Dialer, Version::CURRENT),
        Err(HelloError::WrongDevice { .. })
    ));
    let mut b_as_dialer = transcript;
    std::mem::swap(&mut b_as_dialer.dialer, &mut b_as_dialer.acceptor);
    assert!(matches!(
        verify_hello(&hello, &b_as_dialer, Role::Dialer, Version::CURRENT),
        Err(HelloError::BadSignature(_))
    ));
    let mut swapped_ids = transcript;
    swapped_ids.dialer.endpoint_id = b.endpoint_id();
    swapped_ids.acceptor.endpoint_id = a.endpoint_id();
    assert!(matches!(
        verify_hello(&hello, &swapped_ids, Role::Acceptor, Version::CURRENT),
        Err(HelloError::BadSignature(_))
    ));

    // End to end: a peer holding b's EndpointId echoes a's own hello back; a refuses it.
    let mut node_a = node(&a, root, &cluster.entries()).await;
    let echo = endpoint(&b.secret).await;
    let echo_addr = echo.addr();
    let reflector = tokio::spawn(async move {
        let conn = echo
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let theirs = read_frame(&mut recv).await.unwrap().unwrap();
        assert!(matches!(theirs, Message::Hello(_)));
        write_frame(&mut send, &theirs).await.unwrap();
        closed_code(&conn).await
    });
    let dial = node_a.transport.connect_addr(&b.fp(), echo_addr).await;
    assert!(matches!(dial, Err(SessionError::Hello(_))), "{dial:?}");
    assert_eq!(reflector.await.unwrap(), Some(close_code::HELLO_REJECTED));
    assert!(node_a.no_event());
}

#[tokio::test]
async fn log_heads_exchanged_before_index() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let mut cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let old_entries = cluster.entries();
    cluster.update(&[&a, &b], &[("photos", &[&a, &b]), ("docs", &[&a, &b])]);
    let root = cluster.root_fp();
    let node_a = node(&a, root, &cluster.entries()).await;
    let mut node_b = node(&b, root, &old_entries).await;
    let docs = batch(&a, &root, "docs");
    node_a.store.put_batch(&docs).unwrap();
    assert!(!node_b.transport.spec().folders.contains_key("docs"));

    // a pushes its `docs` batch the moment its session is up; b only knows `docs` from the
    // log entries a sends first, so it accepts the batch only if they were applied before.
    let pushed = docs.clone();
    let (dial, accept) = tokio::join!(node_b.connect(&a, &node_a), async {
        let session = node_a.accept_one().await.unwrap();
        session.send_batch(pushed).unwrap();
        session
    });
    let session = dial.unwrap();
    let _a_side = accept;

    match node_b.next_event().await {
        SessionEvent::LogChanged { spec } => assert!(spec.folders.contains_key("docs")),
        other => panic!("expected the log first, got {other:?}"),
    }
    assert!(
        matches!(node_b.next_event().await, SessionEvent::PeerConnected { peer } if peer == a.fp())
    );
    match node_b.next_event().await {
        SessionEvent::RemoteBatch { batch, stored, .. } => {
            assert_eq!(batch, docs);
            assert_eq!(stored, BatchOutcome::New);
        }
        other => panic!("expected the pushed batch, got {other:?}"),
    }
    assert_eq!(node_b.store.log_entries().unwrap(), cluster.entries());

    // A request for the folder is answered from a's store, including authors b did not name.
    let request = BatchRequest {
        folder: "docs".to_owned(),
        seen: Default::default(),
    };
    session.request_batches(&request).unwrap();
    assert!(matches!(
        node_b.next_event().await,
        SessionEvent::RemoteBatch {
            stored: BatchOutcome::Same,
            ..
        }
    ));
    assert!(matches!(
        node_b.next_event().await,
        SessionEvent::BatchesDone { denied: false, .. }
    ));
}

#[tokio::test]
async fn blocks_denied_without_read() {
    let (a, b, c) = (
        Device::new("a", 2),
        Device::new("b", 3),
        Device::new("c", 4),
    );
    let cluster = Cluster::new(&[&a, &b, &c], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;
    let node_c = node(&c, root, &entries).await;
    let request = node_a.share("photo.jpg", &vec![7u8; 300_000]);

    let (dial, _accept) = tokio::join!(node_c.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    let denied = session.request_blocks("photos", &request).await;
    assert!(
        matches!(denied, Err(TransferError::Refused(BlocksRefusal::Denied))),
        "{denied:?}"
    );
    assert!(!node_c.folder.has_content(&request.content).unwrap());

    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    session.request_blocks("photos", &request).await.unwrap();
    assert!(node_b.folder.has_content(&request.content).unwrap());
}

#[tokio::test]
async fn transfer_resumes_after_disconnect() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;
    let bytes: Vec<u8> = (0..4 * MIB as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let request = node_a.share("video.mp4", &bytes);

    // a's copy goes bad from 2 MiB + 10. b asks for the four 1 MiB pieces at once; a serves
    // pieces 0, 1 and 3 and answers the third that it does not hold this content, so fetchers
    // stop asking it.
    let on_disk = node_a.folder.root().join("video.mp4");
    let mut damaged = bytes.clone();
    damaged[2 * MIB + 10] ^= 0xff;
    std::fs::write(&on_disk, &damaged).unwrap();
    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    let first = session.request_blocks("photos", &request).await;
    assert!(
        matches!(first, Err(TransferError::Refused(BlocksRefusal::NotFound))),
        "{first:?}"
    );
    session.close();
    session.closed().await;

    // After reconnecting to a repaired a, b asks only for what it has not verified: piece 2.
    std::fs::write(&on_disk, &bytes).unwrap();
    let (dial, _accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    let fetched = session.request_blocks("photos", &request).await.unwrap();
    assert_eq!(
        fetched,
        Fetched {
            resumed_from: 3 * MIB as u64,
            reused: 0,
        }
    );
    assert!(node_b.folder.has_content(&request.content).unwrap());
}

#[tokio::test]
async fn oversized_frame_rejected() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let root = cluster.root_fp();
    let node_a = node(&a, root, &cluster.entries()).await;
    let too_large = (MAX_FRAME as u32 + 1).to_be_bytes();
    // A hello (tag 0) may be at most SMALL_FRAME bytes, whatever MAX_FRAME allows.
    let mut large_hello = ((SMALL_FRAME + 1) as u32).to_be_bytes().to_vec();
    large_hello.push(0);

    // Nothing over the limit is ever encoded.
    let huge = Message::LogEntries {
        entries: vec![vec![0; MAX_FRAME]],
    };
    assert!(encode_frame(&huge).is_err());

    // As the first frame, before any hello: over the hello's own limit.
    let raw = endpoint(&b.secret).await;
    let to_a = node_a.transport.endpoint().addr();
    let send_header = async {
        let conn = raw.connect(to_a.clone(), ALPN).await.unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&large_hello).await.unwrap();
        closed_code(&conn).await
    };
    let (accepted, code) = tokio::join!(node_a.accept_one(), send_header);
    assert!(
        matches!(accepted, Err(SessionError::Frame(_))),
        "{accepted:?}"
    );
    assert_eq!(code, Some(close_code::FRAME_TOO_LARGE));

    // From an authenticated peer, after a valid hello: over the largest frame.
    let authenticated = async {
        let conn = raw.connect(to_a.clone(), ALPN).await.unwrap();
        let mut exporter = [0u8; 32];
        conn.export_keying_material(&mut exporter, ALPN, b"")
            .unwrap();
        let transcript = Transcript {
            exporter,
            dialer: Party {
                endpoint_id: b.endpoint_id(),
                device: b.fp(),
            },
            acceptor: Party {
                endpoint_id: a.endpoint_id(),
                device: a.fp(),
            },
            cluster_id: root,
        };
        let hello = sign_hello(&b.key, &transcript, Role::Dialer, Version::CURRENT).unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_frame(&mut send, &Message::Hello(hello))
            .await
            .unwrap();
        let Some(Message::Hello(theirs)) = read_frame(&mut recv).await.unwrap() else {
            panic!("expected a hello");
        };
        verify_hello(&theirs, &transcript, Role::Acceptor, Version::CURRENT).unwrap();
        send.write_all(&too_large).await.unwrap();
        send.write_all(&[0; 64]).await.unwrap();
        closed_code(&conn).await
    };
    let (accepted, code) = tokio::join!(node_a.accept_one(), authenticated);
    assert!(
        matches!(accepted, Err(SessionError::Frame(_))),
        "{accepted:?}"
    );
    assert_eq!(code, Some(close_code::FRAME_TOO_LARGE));
}

/// Hellos and batch signatures bind the cluster ID, not the pinned root: devices whose ID
/// differs from their pin connect and take each other's batches, a device with another ID fails
/// the hello, and a batch signed for the pin instead of the ID ends the session.
#[tokio::test]
async fn cluster_id_separate_from_pin() {
    let (a, b) = (Device::new("a", 2), Device::new("b", 3));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let id = device_key(9).public().fingerprint();
    let cluster_ids = ClusterIdentity { root, id };
    let node_a = node_in(&a, cluster_ids, &entries).await;
    let mut node_b = node_in(&b, cluster_ids, &entries).await;
    let signed_for_id = batch(&a, &id, "photos");
    node_a.store.put_batch(&signed_for_id).unwrap();

    let (dial, accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let session = dial.unwrap();
    let a_side = accept.unwrap();
    assert_eq!(
        node_b.transport.peer_protocols().get(&a.fp()),
        Some(&PROTOCOL_VERSION)
    );
    let request = BatchRequest {
        folder: "photos".to_owned(),
        seen: Default::default(),
    };
    session.request_batches(&request).unwrap();
    match node_b
        .event_where(|event| matches!(event, SessionEvent::RemoteBatch { .. }))
        .await
    {
        SessionEvent::RemoteBatch { batch, stored, .. } => {
            assert_eq!(batch, signed_for_id);
            assert_eq!(stored, BatchOutcome::New);
        }
        _ => unreachable!(),
    }

    // Signed for the pin, the same records are a forgery here.
    a_side.send_batch(batch(&a, &root, "photos")).unwrap();
    let closed = tokio::time::timeout(WAIT, a_side.closed()).await.unwrap();
    assert_eq!(close_code_from(closed), Some(close_code::PROTOCOL));

    // A device of the same log whose ID is the root fails the hello either way round.
    let node_b_root = node(&b, root, &entries).await;
    let (dial, accept) = tokio::join!(node_b_root.connect(&a, &node_a), node_a.accept_one());
    assert!(
        matches!(
            accept,
            Err(SessionError::Hello(HelloError::BadSignature(_)))
        ),
        "{accept:?}"
    );
    assert_eq!(
        close_code_of(&dial.unwrap_err()),
        Some(close_code::HELLO_REJECTED)
    );
    let (dial, accept) = tokio::join!(node_a.connect(&b, &node_b_root), node_b_root.accept_one());
    assert!(
        matches!(
            accept,
            Err(SessionError::Hello(HelloError::BadSignature(_)))
        ),
        "{accept:?}"
    );
    assert_eq!(
        close_code_of(&dial.unwrap_err()),
        Some(close_code::HELLO_REJECTED)
    );
}

/// The outboard messages keep to their limits: the outboard of the largest file that may ask
/// for one fits a frame, one more hash pair does not, and the request and refusal are small.
#[test]
fn outboard_frames_have_their_limits() {
    let pairs = (MAX_OUTBOARD_FILE / (64 * 1024) - 1) as usize;
    let largest = Message::Outboard {
        size: MAX_OUTBOARD_FILE,
        bytes: vec![0; pairs * 64],
    };
    assert!(encode_frame(&largest).is_ok());
    let over = Message::Outboard {
        size: MAX_OUTBOARD_FILE + 64 * 1024,
        bytes: vec![0; (pairs + 1) * 64],
    };
    assert!(matches!(
        encode_frame(&over),
        Err(FrameError::TooLarge {
            limit: MAX_FRAME,
            ..
        })
    ));

    let request = |folder: String| Message::GetOutboard {
        folder,
        content: [0; 32],
    };
    assert!(encode_frame(&request("photos".to_owned())).is_ok());
    assert!(matches!(
        encode_frame(&request("x".repeat(SMALL_FRAME))),
        Err(FrameError::TooLarge {
            limit: SMALL_FRAME,
            ..
        })
    ));
    let refused = Message::OutboardRefused {
        reason: BlocksRefusal::Fetching,
    };
    assert!(encode_frame(&refused).unwrap().len() < 16);
}

/// Each connection runs the newest version both devices speak, whoever dials: `syncroh/4`
/// between current devices, `syncroh/3` with a device that speaks at most that, whose hellos
/// then announce 3, and `syncroh/2` between that device and one that speaks only `syncroh/2`.
/// Over `syncroh/2` a fetch never asks for an outboard, so it reuses nothing of an older file
/// at the path; over `syncroh/3` and `syncroh/4` it does.
#[tokio::test]
async fn sessions_run_the_newest_shared_version() {
    let (a, b, c, d) = (
        Device::new("a", 2),
        Device::new("b", 3),
        Device::new("c", 4),
        Device::new("d", 5),
    );
    let cluster = Cluster::new(&[&a, &b, &c, &d], &[("photos", &[&a, &b, &c, &d])]);
    let (root, entries) = (cluster.root_fp(), cluster.entries());
    let node_a = node(&a, root, &entries).await;
    let node_b = node(&b, root, &entries).await;
    let node_c = node(&c, root, &entries).await;
    let node_d = node(&d, root, &entries).await;
    node_c.transport.set_newest_protocol(Version::V3);
    node_d.transport.set_newest_protocol(Version::V2);

    let (dial, accept) = tokio::join!(node_b.connect(&a, &node_a), node_a.accept_one());
    let b_to_a = dial.unwrap();
    assert_eq!(b_to_a.protocol(), Version::V4);
    assert_eq!(accept.unwrap().protocol(), Version::V4);
    assert_eq!(node_a.transport.peer_protocols().get(&b.fp()), Some(&4));

    let (dial, accept) = tokio::join!(node_a.connect(&c, &node_c), node_c.accept_one());
    assert_eq!(dial.unwrap().protocol(), Version::V3);
    assert_eq!(accept.unwrap().protocol(), Version::V3);
    let (dial, accept) = tokio::join!(node_c.connect(&a, &node_a), node_a.accept_one());
    let c_to_a = dial.unwrap();
    assert_eq!(c_to_a.protocol(), Version::V3);
    assert_eq!(accept.unwrap().protocol(), Version::V3);
    assert_eq!(node_a.transport.peer_protocols().get(&c.fp()), Some(&3));
    assert_eq!(node_c.transport.peer_protocols().get(&a.fp()), Some(&3));

    let (dial, accept) = tokio::join!(node_d.connect(&c, &node_c), node_c.accept_one());
    let d_to_c = dial.unwrap();
    assert_eq!(d_to_c.protocol(), Version::V2);
    assert_eq!(accept.unwrap().protocol(), Version::V2);
    assert_eq!(node_c.transport.peer_protocols().get(&d.fp()), Some(&2));

    let old: Vec<u8> = (0..MIB as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect();
    let mut new = old.clone();
    new[100_000] ^= 0xff;
    let request = node_a.share("video.mp4", &new);
    node_c.share("video.mp4", &new);
    for holder in [&node_b, &node_d] {
        std::fs::write(holder.folder.root().join("video.mp4"), &old).unwrap();
    }
    let fetched = d_to_c.request_blocks("photos", &request).await.unwrap();
    assert_eq!(fetched.reused, 0);
    assert!(node_d.folder.has_content(&request.content).unwrap());
    let fetched = b_to_a.request_blocks("photos", &request).await.unwrap();
    assert_eq!(fetched.reused, (MIB - 64 * 1024) as u64);
    assert!(node_b.folder.has_content(&request.content).unwrap());
}
