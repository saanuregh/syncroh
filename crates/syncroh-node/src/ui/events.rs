// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `/events`: the node's change events (M3 decision 9) as server-sent events. Each message's
//! data is `folder:<id>`, `cluster`, `peers` or `lagged`; the page refetches what it shows.
//! The stream ends when the UI stops or the node goes away.

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use tokio::sync::broadcast::error::RecvError;

use super::{AppState, node};
use crate::api::Event;

/// A comment line this often keeps idle connections open through proxies and tells the page
/// the daemon is still there.
const KEEP_ALIVE: Duration = Duration::from_secs(15);

fn data(event: &Event) -> String {
    match event {
        Event::Folder(id) => format!("folder:{id}"),
        Event::Cluster => "cluster".to_owned(),
        Event::Peers => "peers".to_owned(),
        Event::Paused => "paused".to_owned(),
        Event::Lagged => "lagged".to_owned(),
    }
}

pub(super) async fn events(State(app): State<AppState>) -> Response {
    let receiver = match node(&app) {
        Ok(node) => node.subscribe(),
        Err(response) => return response,
    };
    let stopping = app.stopping.clone();
    let events = stream::unfold(
        (receiver, stopping),
        |(mut receiver, mut stopping)| async move {
            if *stopping.borrow() {
                return None;
            }
            let event = tokio::select! {
                received = receiver.recv() => match received {
                    Ok(event) => event,
                    Err(RecvError::Lagged(_)) => Event::Lagged,
                    Err(RecvError::Closed) => return None,
                },
                // Only `UiServer::stop` changes it.
                _ = stopping.changed() => return None,
            };
            let message = SseEvent::default().data(data(&event));
            Some((Ok::<_, Infallible>(message), (receiver, stopping)))
        },
    );
    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
        .into_response()
}
