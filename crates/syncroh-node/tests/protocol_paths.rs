// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The path-naming requests of `syncroh/4` (M5 decision 2), sent by hand: served on a
//! `syncroh/4` session, refused as malformed on a `syncroh/3` one, where the hash-only
//! requests still work.

mod protocol_support;

use protocol_support::*;

/// What [`connect_x`] sets up; the nodes, endpoint and session live as long as it does.
struct Connected {
    _node_a: Node,
    _session: Session,
    _x_endpoint: Endpoint,
    conn: Connection,
    request: BlockRequest,
}

/// A shares `video.mp4`; x, a member run by hand, connects to A over `version`.
async fn connect_x(version: Version) -> Connected {
    let (a, x) = (Device::new("a", 2), Device::new("x", 4));
    let cluster = Cluster::new(&[&a, &x], &[("photos", &[&a, &x])]);
    let node_a = node(&a, cluster.root_fp(), &cluster.entries()).await;
    let request = node_a.share("video.mp4", &vec![5; 3 * MIB / 2]);
    let x_endpoint = endpoint_speaking(&x.secret, version).await;
    let a_addr = node_a.transport.endpoint().addr();
    let (conn, accepted) = tokio::join!(
        dial_raw(&x_endpoint, &x, &a, a_addr, &cluster, version),
        node_a.accept_one()
    );
    Connected {
        _node_a: node_a,
        _session: accepted.unwrap(),
        _x_endpoint: x_endpoint,
        conn,
        request,
    }
}

fn path_blocks(request: &BlockRequest) -> Message {
    Message::GetPathBlocks {
        folder: "photos".to_owned(),
        path: request.path.clone(),
        content: request.content,
        ranges: vec![(0, 16)],
    }
}

fn path_outboard(request: &BlockRequest) -> Message {
    Message::GetPathOutboard {
        folder: "photos".to_owned(),
        path: request.path.clone(),
        content: request.content,
    }
}

#[tokio::test]
async fn a_syncroh_4_session_serves_path_requests() {
    let Connected { conn, request, .. } = &connect_x(Version::V4).await;

    let answer = ask(conn, &path_blocks(request)).await;
    assert!(
        matches!(answer.as_slice(), [Message::Blocks { ranges, .. }, Message::BlocksEnd] if ranges == &[(0, 64)]),
        "{answer:?}"
    );
    let answer = ask(conn, &path_outboard(request)).await;
    assert!(
        matches!(answer.as_slice(), [Message::Outboard { size, .. }] if *size == request.size),
        "{answer:?}"
    );
}

#[tokio::test]
async fn a_syncroh_3_session_refuses_path_requests() {
    let Connected { conn, request, .. } = &connect_x(Version::V3).await;

    for message in [path_blocks(request), path_outboard(request)] {
        let answer = ask(conn, &message).await;
        assert_eq!(
            answer,
            [Message::BlocksRefused(BlocksRefusal::BadRequest)],
            "{message:?}"
        );
    }
    let by_hash = Message::GetBlocks {
        folder: "photos".to_owned(),
        content: request.content,
        ranges: vec![(0, 16)],
    };
    let answer = ask(conn, &by_hash).await;
    assert!(
        matches!(
            answer.as_slice(),
            [Message::Blocks { .. }, Message::BlocksEnd]
        ),
        "{answer:?}"
    );
}
