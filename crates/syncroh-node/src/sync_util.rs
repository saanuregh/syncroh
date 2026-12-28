// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers for the standard library's locks and shutdown synchronization.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

/// Locks `mutex`; a thread that panicked while holding it does not make every later caller
/// panic too.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Waits until `handle` has at most `expected` strong references or `deadline` passes, so
/// background tasks finish releasing resources (transport state, `redb` store) before shutdown
/// returns.
pub(crate) async fn wait_until_released<T>(
    handle: &Arc<T>,
    expected: usize,
    deadline: Instant,
    what: &str,
) {
    loop {
        let count = Arc::strong_count(handle);
        if count <= expected {
            return;
        }
        if Instant::now() >= deadline {
            tracing::warn!(
                holders = count - expected,
                "background tasks still hold the {what} at shutdown; stopping without waiting \
                 for them"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wait_until_released_waits_for_background_clone() {
        let shared = Arc::new(());
        let bg = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(bg);
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        wait_until_released(&shared, 1, deadline, "test").await;
        assert_eq!(Arc::strong_count(&shared), 1);
    }
}
