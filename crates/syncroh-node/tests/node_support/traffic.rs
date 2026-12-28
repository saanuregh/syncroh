// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers for tests that watch how much nodes send each other, and a node that is slow at it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use tokio::sync::oneshot;

use super::*;

/// How long a [`SlowNode`] sleeps at a time. Shorter sleeps let it keep up with the other holders
/// on a busy machine; much longer ones make the test slow and flaky.
pub const STALL: Duration = Duration::from_millis(200);

/// Deterministic bytes that do not compress (xorshift64*).
pub fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        out.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// UDP payload bytes the node's endpoint sent.
pub fn sent(node: &Node) -> u64 {
    let socket = &node.endpoint().metrics().socket;
    socket.send_ipv4.get() + socket.send_ipv6.get()
}

/// Syncs `node` until `done` holds, or fails after [`WAIT`].
pub async fn sync_until(node: &Node, what: &str, done: impl Fn() -> bool) {
    sync_until_within(node, what, WAIT, done).await;
}

/// [`sync_until`] with a limit of its own.
pub async fn sync_until_within(node: &Node, what: &str, limit: Duration, done: impl Fn() -> bool) {
    let started = Instant::now();
    loop {
        sync_within(node, limit).await;
        if done() {
            return;
        }
        assert!(started.elapsed() < limit, "{what} never happened");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until `node` has a session with `count` peers.
pub async fn wait_connected(node: &Node, count: usize) {
    let started = Instant::now();
    loop {
        if node.status().await.unwrap().peers.len() == count {
            return;
        }
        assert!(started.elapsed() < WAIT, "never connected to {count} peers");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn stop_all(nodes: impl IntoIterator<Item = Node>) {
    for node in nodes {
        node.stop().await.unwrap();
    }
}

/// A node on a runtime of its own, whose only thread sleeps for `stall` most of the time while
/// `slow` is set: a device that serves far slower than the others.
pub struct SlowNode {
    pub node: Node,
    slow: Arc<AtomicBool>,
    done: oneshot::Sender<()>,
}

impl SlowNode {
    pub async fn start(device: &Device, cluster: &Cluster, stall: Duration) -> SlowNode {
        let store = Store::open(device.state_dir().join("index.redb")).unwrap();
        store.put_log_entries(&cluster.entries()).unwrap();
        drop(store);
        let options = device.options();
        let slow = Arc::new(AtomicBool::new(false));
        let (started, node) = oneshot::channel();
        let (done, finish) = oneshot::channel::<()>();
        let throttle = slow.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                // Deliberately blocks the runtime's only thread: everything else on it runs
                // in short gaps between the sleeps.
                tokio::spawn(async move {
                    loop {
                        if throttle.load(Ordering::Relaxed) {
                            std::thread::sleep(stall);
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                });
                let _ = started.send(Node::start(options).await.unwrap());
                let _ = finish.await;
            });
        });
        SlowNode {
            node: node.await.unwrap(),
            slow,
            done,
        }
    }

    pub fn set_slow(&self, slow: bool) {
        self.slow.store(slow, Ordering::Relaxed);
    }

    pub async fn stop(self) {
        self.set_slow(false);
        let _ = self.node.stop().await;
        let _ = self.done.send(());
    }
}
