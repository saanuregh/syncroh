// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The task that keeps the app up to date with the engine.

use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use syncroh_node::Node;
use syncroh_node::api::{self, Command, Health, Overview, Reply};
use syncroh_node::news::News;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::time::Instant;
use tracing::warn;

use crate::error::AppError;

/// The shortest time between two calls of a listener.
const LISTENER_GAP: Duration = Duration::from_millis(250);

/// Told how the device is doing.
pub trait OverviewListener: Send + Sync {
    /// Called with the current overview after `start`, and again after every change of it, at
    /// most about 4 times a second. Calls come one at a time from a background thread; switch
    /// to the main thread before touching the screen.
    fn changed(&self, overview: Overview);

    /// Something new waits for the user: show a notification with this title and text. Each need
    /// is told once. Take the notification away once [`Overview::needs`] is empty.
    fn needs_you(&self, title: String, text: String);

    /// Whether files are looked at, received or sent now. Keep the processor awake meanwhile;
    /// pauses of a few seconds are normal.
    fn busy(&self, busy: bool);
}

pub(crate) async fn fetch(node: &Arc<Node>) -> Result<Overview, AppError> {
    match api::handle(node, Command::Overview).await? {
        Reply::Overview(overview) => Ok(overview),
        other => Err(unexpected(&other)),
    }
}

pub(crate) fn unexpected(reply: &Reply) -> AppError {
    AppError::new(format!("the engine sent an unexpected answer: {reply:?}"))
}

/// What the user was told, for as long as the process lives: a phone starts and stops the engine
/// often, and the same need must not notify each time.
static NEWS: LazyLock<Mutex<News>> = LazyLock::new(Mutex::default);

/// Hands `listener` the overview now and after each change, until the node stops. Changes
/// inside [`LISTENER_GAP`] become one call; events the engine dropped because this task was
/// slow count as a change.
pub(crate) async fn announce(node: Arc<Node>, listener: Arc<dyn OverviewListener>) {
    let mut events = node.subscribe();
    let mut serving = node.serving();
    let mut shown = None;
    let mut told_busy = false;
    // Whether anything was sent since the last look, however short it was.
    let mut sent = false;
    loop {
        let asked = fetch(&node).await;
        let next = Instant::now() + LISTENER_GAP;
        match asked {
            Ok(overview) if shown.as_ref() == Some(&overview) => {}
            Ok(overview) => {
                shown = Some(overview.clone());
                let listener = listener.clone();
                // The app's code may block or panic.
                let told = tokio::task::spawn_blocking(move || tell(&*listener, overview)).await;
                if let Err(error) = told {
                    warn!(%error, "the app's overview listener failed");
                }
            }
            Err(error) => warn!(%error, "reading the overview for the app"),
        }
        let syncing = shown.as_ref().is_some_and(|overview| {
            matches!(overview.state.health, Health::Fetching | Health::Syncing)
        });
        let sent_before = std::mem::take(&mut sent);
        let busy = syncing || sent_before || *serving.borrow_and_update() > 0;
        if busy != told_busy {
            told_busy = busy;
            let listener = listener.clone();
            let told = tokio::task::spawn_blocking(move || listener.busy(busy)).await;
            if let Err(error) = told {
                warn!(%error, "the app's overview listener failed");
            }
        }
        tokio::select! {
            event = events.recv() => match event {
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            changed = serving.changed() => if changed.is_err() {
                return;
            } else {
                sent = true;
            },
            () = tokio::time::sleep_until(next), if sent_before => {}
        }
        tokio::time::sleep_until(next).await;
        while !matches!(
            events.try_recv(),
            Err(TryRecvError::Empty | TryRecvError::Closed)
        ) {}
    }
}

fn tell(listener: &dyn OverviewListener, overview: Overview) {
    let note = NEWS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .next(&overview.needs, std::time::Instant::now());
    listener.changed(overview);
    if let Some(note) = note {
        listener.needs_you(note.title, note.body);
    }
}
