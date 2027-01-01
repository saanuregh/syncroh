// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The web UI (M3 decisions 3-9): HTML pages the daemon serves over HTTP on a loopback
//! address, `[ui] address` (`127.0.0.1:7317` by default).
//!
//! - [`start`] binds the address when `[ui] enable` is on. A bind failure is a warning in
//!   `status`, never a daemon failure.
//! - Sign-in and request checks are in `auth.rs`; `syncroh ui` gets a one-time login link
//!   over the API socket.
//! - Pages call the same API handlers as the CLI, in-process (`api::handlers`), so every row
//!   means what `syncroh status` and friends say. State changes are POSTs that redirect.
//! - `/events` relays the node's change events as server-sent events; `assets/app.js`
//!   refetches the page and swaps its blocks.
//! - The router holds the node weakly, so an open page or event stream never keeps the daemon
//!   from stopping.

mod actions;
mod auth;
mod controls;
mod events;
mod folder_page;
mod html;
mod layout;
mod lists;
mod pages;
mod rows;
mod setup;
mod states;

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub(crate) use auth::UiState;

use crate::node::Node;

/// How long [`UiServer::stop`] waits for open requests before it drops them.
const STOP_LIMIT: Duration = Duration::from_secs(5);

/// What every handler gets.
#[derive(Clone)]
struct AppState {
    node: Weak<Node>,
    ui: Arc<UiState>,
    /// Turns true when the server stops; event streams end then.
    stopping: watch::Receiver<bool>,
}

/// The running web UI, or none when it is off or could not bind.
pub struct UiServer {
    address: Option<SocketAddr>,
    stopping: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    ui: Arc<UiState>,
}

/// Serves the web UI for `node` when `[ui] enable` is on (as the node started with it).
pub async fn start(node: &Arc<Node>) -> UiServer {
    let ui = node.ui().clone();
    let (stopping, stop) = watch::channel(false);
    let off = |ui: Arc<UiState>, stopping| UiServer {
        address: None,
        stopping,
        task: None,
        ui,
    };
    let settings = ui.settings().clone();
    if !settings.enable {
        return off(ui, stopping);
    }
    let bound = TcpListener::bind(settings.address)
        .await
        .and_then(|listener| Ok((listener.local_addr()?, listener)));
    let (address, listener) = match bound {
        Ok(bound) => bound,
        Err(error) => {
            let reason = format!(
                "the web UI could not listen on {}: {error}",
                settings.address
            );
            warn!("{reason}");
            ui.set_failed(reason);
            return off(ui, stopping);
        }
    };
    if let Err(reason) = ui.set_listening(address) {
        warn!("{reason}");
        ui.set_failed(reason);
        return off(ui, stopping);
    }
    let app = AppState {
        node: Arc::downgrade(node),
        ui: ui.clone(),
        stopping: stop.clone(),
    };
    let router = router(app);
    let mut stop = stop;
    let task = tokio::spawn(async move {
        let shutdown = async move {
            let _ = stop.wait_for(|stopping| *stopping).await;
        };
        if let Err(error) = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await
        {
            warn!(%error, "the web UI stopped");
        }
    });
    info!(%address, "serving the web UI; `syncroh ui` opens it");
    UiServer {
        address: Some(address),
        stopping,
        task: Some(task),
        ui,
    }
}

impl UiServer {
    /// The address it listens on.
    pub fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    /// Ends the event streams, waits up to [`STOP_LIMIT`] for open requests, and signs every
    /// session out.
    pub async fn stop(mut self) {
        let _ = self.stopping.send(true);
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(STOP_LIMIT, &mut task).await.is_err()
        {
            task.abort();
            let _ = task.await;
        }
        self.ui.set_off();
    }
}

fn router(app: AppState) -> Router {
    Router::new()
        .route("/", get(pages::overview_page))
        .route("/folders", get(pages::folders))
        .route("/folders/{id}", get(folder_page::folder))
        .route("/devices", get(lists::devices))
        .route("/proposals", get(lists::proposals))
        .route("/conflicts", get(lists::conflicts))
        .route("/trash", get(lists::trash_index))
        .route("/trash/{folder}", get(lists::trash))
        .route("/cluster", get(lists::cluster))
        .route("/invite", get(setup::invite_page).post(setup::invite))
        .route("/join", get(setup::join_page).post(setup::join))
        .route("/join/confirm", post(setup::confirm))
        .route("/join/stop", post(setup::stop))
        .route("/events", get(events::events))
        .route("/sync", post(actions::sync))
        .route("/pause", post(actions::pause))
        .route("/unpause", post(actions::unpause))
        .route("/folders/{id}/resume", post(actions::resume))
        .route("/folders/{id}/reject", post(actions::reject))
        .route("/folders/{id}/override", post(actions::override_folder))
        .route("/folders/{id}/share", post(actions::share))
        .route("/trash/{folder}/restore", post(actions::restore))
        .route("/proposals/approve", post(actions::approve))
        .route("/devices/remove", post(actions::remove))
        .route("/login", get(login))
        .route("/assets/app.js", get(script))
        .route("/assets/app.css", get(style))
        .fallback(not_found)
        .layer(from_fn_with_state(app.clone(), auth::guard))
        .with_state(app)
}

/// The node while it runs; a stopping daemon answers 503.
fn node(app: &AppState) -> Result<Arc<Node>, Response> {
    app.node.upgrade().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            layout::bare_page("The daemon is stopping."),
        )
            .into_response()
    })
}

async fn login(
    State(app): State<AppState>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let token = query
        .iter()
        .find(|(key, _)| key == "t")
        .map(|(_, value)| value.as_str())
        .unwrap_or("");
    match app.ui.redeem(token) {
        Some((session, page)) => (
            [(header::SET_COOKIE, auth::session_cookie(session))],
            Redirect::to(&page),
        )
            .into_response(),
        None => layout::signed_out().into_response(),
    }
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        layout::bare_page("There is no such page. Go back to the overview: /"),
    )
        .into_response()
}

const APP_JS: &str = include_str!("ui/assets/app.js");
const APP_CSS: &str = include_str!("ui/assets/app.css");

async fn script() -> Response {
    asset("text/javascript; charset=utf-8", APP_JS)
}

async fn style() -> Response {
    asset("text/css; charset=utf-8", APP_CSS)
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}
