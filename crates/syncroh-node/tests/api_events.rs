// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local API's event stream (M3 decision 9) against a running node and API server.

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;

use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use node_support::*;
use syncroh_node::api::{self, ApiListener, Command, Event, Reply};
use syncroh_node::syncroh_core::spec::FolderEntry;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// A node behind its API socket.
struct Served {
    node: Arc<Node>,
    socket: PathBuf,
    shutdown: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

async fn serve(device: &Device, node: Node) -> Served {
    let lock = api::lock_state_dir(&device.state_dir()).unwrap();
    let socket = device.dir.path().join("run").join(api::SOCKET_FILE_NAME);
    let listener = ApiListener::bind(&socket, &lock).await.unwrap();
    let node = Arc::new(node);
    let (shutdown, stop) = oneshot::channel::<()>();
    let served = node.clone();
    let server = tokio::spawn(async move {
        let _lock = lock;
        api::serve(&listener, served, async {
            let _ = stop.await;
        })
        .await;
    });
    Served {
        node,
        socket,
        shutdown,
        server,
    }
}

impl Served {
    async fn stop(self) {
        let _ = self.shutdown.send(());
        self.server.await.unwrap();
        let node = Arc::into_inner(self.node).expect("only the test holds the node");
        node.stop().await.unwrap();
    }
}

/// Events read by a blocking thread, as the CLI reads them.
struct Subscriber {
    events: mpsc::Receiver<Event>,
}

impl Subscriber {
    fn start(socket: &std::path::Path) -> Subscriber {
        let mut stream = api::subscribe(socket).unwrap();
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(Some(event)) = stream.next_event() {
                if sender.send(event).is_err() {
                    break;
                }
            }
        });
        Subscriber { events }
    }

    /// Drops whatever arrived until the stream has been quiet for `quiet`.
    fn drain(&self, quiet: Duration) {
        while self.events.recv_timeout(quiet).is_ok() {}
    }

    fn wait_for(&self, wanted: &Event) {
        let deadline = std::time::Instant::now() + WAIT;
        let mut seen = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self.events.recv_timeout(left) {
                Ok(event) if &event == wanted => return,
                Ok(event) => seen.push(event),
                Err(_) => panic!("no {wanted:?} in time; saw {seen:?}"),
            }
        }
    }
}

/// Waits in a blocking task, so the node and server keep running on the test's runtime.
async fn wait_for(subscriber: Subscriber, wanted: Event) -> Subscriber {
    tokio::task::spawn_blocking(move || {
        subscriber.wait_for(&wanted);
        subscriber
    })
    .await
    .unwrap()
}

async fn drain(subscriber: Subscriber) -> Subscriber {
    tokio::task::spawn_blocking(move || {
        subscriber.drain(Duration::from_millis(1500));
        subscriber
    })
    .await
    .unwrap()
}

async fn subscribe(socket: &std::path::Path) -> Subscriber {
    let socket = socket.to_owned();
    tokio::task::spawn_blocking(move || Subscriber::start(&socket))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_change_sends_folder_event() {
    let a = Device::new("a", 41);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let served = serve(&a, a.start(&cluster).await.unwrap()).await;
    sync(&served.node).await;
    let subscriber = drain(subscribe(&served.socket).await).await;

    a.write("photos", "hello.txt", b"hello");
    sync(&served.node).await;
    wait_for(subscriber, Event::Folder("photos".to_owned())).await;
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_apply_sends_cluster_event() {
    let a = Device::new("a", 42);
    let cluster = Cluster::with_admins(1, &[a.member()], &[("photos", &["a"])], &[("a", &a)]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let served = serve(&a, a.start(&cluster).await.unwrap()).await;
    let subscriber = subscribe(&served.socket).await;

    let mut next = served.node.log().await.unwrap().head_spec();
    next.folders.push(FolderEntry {
        id: "docs".to_owned(),
        devices: vec!["a".to_owned()],
        groups: Vec::new(),
        receive_only: Vec::new(),
        send_only: Vec::new(),
    });
    served.node.apply_spec(next).await.unwrap();
    wait_for(subscriber, Event::Cluster).await;
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_connect_sends_peers_event() {
    let (a, b) = (Device::new("a", 43), Device::new("b", 44));
    let cluster = Cluster::new(&[&a, &b], &[("photos", &[&a, &b])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let served = serve(&a, a.start(&cluster).await.unwrap()).await;
    let subscriber = subscribe(&served.socket).await;

    let node_b = b.start(&cluster).await.unwrap();
    introduce(&a, &served.node, &b, &node_b);
    sync(&served.node).await;
    wait_for(subscriber, Event::Peers).await;
    node_b.stop().await.unwrap();
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_subscriber_does_not_block_other_connections() {
    let a = Device::new("a", 45);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    a.write_config(&cluster.root_fp(), &["photos"]);
    let served = serve(&a, a.start(&cluster).await.unwrap()).await;
    // Subscribed, and never read from.
    let socket = served.socket.clone();
    let idle = tokio::task::spawn_blocking(move || api::subscribe(&socket).unwrap())
        .await
        .unwrap();

    let socket = served.socket.clone();
    let answers = tokio::time::timeout(
        WAIT,
        tokio::task::spawn_blocking(move || {
            (0..3)
                .map(|_| api::call(&socket, Command::Status).unwrap())
                .collect::<Vec<_>>()
        }),
    )
    .await
    .expect("status answered while a subscriber is idle")
    .unwrap();
    assert!(
        answers
            .iter()
            .all(|reply| matches!(reply, Reply::Status(_)))
    );
    a.write("photos", "hello.txt", b"hello");
    sync(&served.node).await;
    drop(idle);
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_rotation_and_snapshot_send_cluster_events() {
    let (a, b) = (Device::new("a", 46), Device::new("b", 47));
    let mut cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member()],
        &[("photos", &["a", "b"])],
        &[("a", &a), ("b", &b)],
    );
    let mut two = cluster.log.head_spec();
    two.approvals = 2;
    cluster.log.apply(two, &cluster.root).unwrap();
    a.write_config(&cluster.root_fp(), &["photos"]);
    b.write_config(&cluster.root_fp(), &["photos"]);
    let served_a = serve(&a, a.start(&cluster).await.unwrap()).await;
    let served_b = serve(&b, b.start(&cluster).await.unwrap()).await;
    introduce(&a, &served_a.node, &b, &served_b.node);
    sync(&served_a.node).await;
    sync(&served_b.node).await;

    // Creating and receiving an open proposal both emit Event::Cluster.
    let sub_a = drain(subscribe(&served_a.socket).await).await;
    let sub_b = drain(subscribe(&served_b.socket).await).await;
    let mut proposed = served_a.node.log().await.unwrap().head_spec();
    proposed.folders.push(FolderEntry {
        id: "docs".to_owned(),
        devices: vec!["a".to_owned(), "b".to_owned()],
        groups: Vec::new(),
        receive_only: Vec::new(),
        send_only: Vec::new(),
    });
    let syncroh_node::node::ApplyOutcome::Proposed(proposal, _) =
        served_a.node.apply_or_propose(proposed).await.unwrap()
    else {
        panic!("expected a proposal with approvals = 2");
    };
    let sub_a = wait_for(sub_a, Event::Cluster).await;
    let sub_b = wait_for(sub_b, Event::Cluster).await;

    // Approve so the head moves cleanly before rotating.
    served_b.node.approve(proposal.id().unwrap()).await.unwrap();
    let sub_a = wait_for(sub_a, Event::Cluster).await;
    let sub_b = wait_for(sub_b, Event::Cluster).await;
    let sub_a = drain(sub_a).await;
    let sub_b = drain(sub_b).await;

    // Root rotation emits Event::Cluster on both the author and peers.
    let plan = served_a.node.rotation_plan().await.unwrap();
    let new_root = SigningKey::from_seed(&Seed::from_bytes(&[91; 32]), "root").unwrap();
    let mut rotation = Entry::new(
        plan.head,
        EntryBody::RootRotate {
            new_root: new_root.public(),
        },
    );
    rotation.sign(&cluster.root).unwrap();
    rotation.sign(&new_root).unwrap();
    served_a.node.apply_rotation(rotation).await.unwrap();
    let sub_a = wait_for(sub_a, Event::Cluster).await;
    let sub_b = wait_for(sub_b, Event::Cluster).await;
    let sub_a = drain(sub_a).await;
    let sub_b = drain(sub_b).await;

    // Snapshot emits Event::Cluster on both the author and peers.
    let mut snap = served_a.node.snapshot_plan().await.unwrap().entry;
    snap.sign(&new_root).unwrap();
    served_a.node.apply_snapshot(snap).await.unwrap();
    let _sub_a = wait_for(sub_a, Event::Cluster).await;
    let _sub_b = wait_for(sub_b, Event::Cluster).await;

    served_b.stop().await;
    served_a.stop().await;
}
