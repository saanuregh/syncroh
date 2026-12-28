// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The state-changing POSTs. Each asks the node through the API handlers, as the CLI command
//! of the same name does, leaves a one-time notice for the next page, and redirects (303).
//! [`super::auth::guard`] has already checked the session and the form token.

use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use syncroh_core::log::LogHash;

use super::auth::{Flash, FormFields, SessionId};
use super::html::{count, url_part};
use super::pages::ask;
use super::{AppState, node};
use crate::api::{ApiError, Command, Reply};
use crate::node::Node;

/// How long `/sync` waits before it answers that the sync goes on in the background.
const SYNC_WAIT: Duration = Duration::from_secs(3);

/// Leaves `text` for the next page and redirects to `to`.
pub(super) fn done(
    app: &AppState,
    session: SessionId,
    ok: bool,
    text: String,
    to: &str,
) -> Response {
    app.ui.with_session(session, |session| {
        session.flash = Some(Flash { ok, text });
    });
    Redirect::to(to).into_response()
}

/// The answer's notice: `ok` for success, the daemon's message for a failure.
fn outcome(
    app: &AppState,
    session: SessionId,
    result: Result<Reply, ApiError>,
    ok: impl FnOnce(Reply) -> String,
    to: &str,
) -> Response {
    match result {
        Ok(reply) => done(app, session, true, ok(reply), to),
        Err(error) => done(app, session, false, error.message, to),
    }
}

/// A local path to come back to: it starts with one `/` and stays on this host.
fn local_path(path: Option<&str>) -> &str {
    match path {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains('\\')
                && !path.contains("://") =>
        {
            path
        }
        _ => "/",
    }
}

async fn ask_node(app: &AppState, command: Command) -> Result<Result<Reply, ApiError>, Response> {
    let node: Arc<Node> = node(app)?;
    Ok(ask(&node, command).await)
}

macro_rules! asked {
    ($app:expr, $command:expr) => {
        match ask_node(&$app, $command).await {
            Ok(result) => result,
            Err(response) => return response,
        }
    };
}

/// `s`: a scan of every folder and a pull from every connected device. A long sync goes on
/// after the answer; the page refreshes as folders change.
pub(super) async fn sync(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    let back = local_path(fields.get("back")).to_owned();
    let node = match node(&app) {
        Ok(node) => node,
        Err(response) => return response,
    };
    match tokio::time::timeout(SYNC_WAIT, ask(&node, Command::Sync)).await {
        Err(_) => done(
            &app,
            session,
            true,
            "Syncing; this page updates as folders change.".to_owned(),
            &back,
        ),
        Ok(result) => outcome(
            &app,
            session,
            result,
            |reply| match reply {
                Reply::Synced { still_changing } if !still_changing.is_empty() => format!(
                    "Synced. {} still changing; they sync once they settle.",
                    count(still_changing.len(), "file")
                ),
                _ => "Synced.".to_owned(),
            },
            &back,
        ),
    }
}

pub(super) async fn pause(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    set_paused(app, session, &fields, true).await
}

pub(super) async fn unpause(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    set_paused(app, session, &fields, false).await
}

async fn set_paused(
    app: AppState,
    session: SessionId,
    fields: &FormFields,
    paused: bool,
) -> Response {
    let result = asked!(app, Command::SetPaused { paused });
    let text = if paused {
        "Syncing is paused on this device."
    } else {
        "Syncing continues."
    };
    let back = local_path(fields.get("back"));
    outcome(&app, session, result, |_| text.to_owned(), back)
}

pub(super) async fn resume(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(id): Path<String>,
) -> Response {
    let command = Command::FolderResume { id: id.clone() };
    folder_action(app, session, id, command, "the held deletes are confirmed").await
}

pub(super) async fn reject(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(id): Path<String>,
) -> Response {
    let command = Command::FolderReject { id: id.clone() };
    folder_action(app, session, id, command, "the held deletes are undone").await
}

pub(super) async fn override_folder(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(id): Path<String>,
) -> Response {
    let command = Command::FolderOverride { id: id.clone() };
    folder_action(app, session, id, command, "this device's version is pushed").await
}

/// Asks `command` about folder `id` and goes back to its page, noting `{id}: {done_text}.`.
async fn folder_action(
    app: AppState,
    session: SessionId,
    id: String,
    command: Command,
    done_text: &str,
) -> Response {
    let result = asked!(app, command);
    let to = format!("/folders/{}", url_part(&id));
    outcome(
        &app,
        session,
        result,
        |_| format!("{id}: {done_text}."),
        &to,
    )
}

/// What an apply-or-propose answer means for the user.
fn applied(reply: Reply, applied: String, proposed: String) -> String {
    match reply {
        Reply::Proposed(row) => format!(
            "{proposed}; it needs {} more.",
            count(row.required.saturating_sub(row.approvals), "approval")
        ),
        _ => applied,
    }
}

pub(super) async fn share(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
    Path(id): Path<String>,
) -> Response {
    let to = format!("/folders/{}", url_part(&id));
    let devices = fields.all("device");
    if devices.is_empty() {
        return done(
            &app,
            session,
            false,
            "Pick at least one device to share with.".to_owned(),
            &to,
        );
    }
    let names = devices.join(", ");
    let result = asked!(
        app,
        Command::FolderShare {
            id: id.clone(),
            devices
        }
    );
    outcome(
        &app,
        session,
        result,
        |reply| {
            applied(
                reply,
                format!("Shared {id} with {names}."),
                format!("Proposed sharing {id} with {names}"),
            )
        },
        &to,
    )
}

pub(super) async fn restore(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
    Path(folder): Path<String>,
) -> Response {
    let to = format!("/trash/{}", url_part(&folder));
    let id = fields.get("id").unwrap_or_default().to_owned();
    let result = asked!(app, Command::TrashRestore { folder, id });
    outcome(
        &app,
        session,
        result,
        |reply| match reply {
            Reply::Restored { path } => format!("Restored {path}."),
            _ => "Restored.".to_owned(),
        },
        &to,
    )
}

pub(super) async fn approve(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    let to = "/proposals";
    let id = fields.get("id").unwrap_or_default();
    let Ok(id) = id.parse::<LogHash>() else {
        return done(
            &app,
            session,
            false,
            format!("{id:?} is not a proposal id."),
            to,
        );
    };
    let result = asked!(app, Command::ProposalApprove { id });
    outcome(
        &app,
        session,
        result,
        |reply| {
            applied(
                reply,
                "Approved; the change is applied.".to_owned(),
                "Approved".to_owned(),
            )
        },
        to,
    )
}

pub(super) async fn remove(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    let name = fields.get("name").unwrap_or_default().to_owned();
    let result = asked!(app, Command::DeviceRemove { name: name.clone() });
    outcome(
        &app,
        session,
        result,
        |reply| {
            applied(
                reply,
                format!("Removed {name}."),
                format!("Proposed removing {name}"),
            )
        },
        "/devices",
    )
}

#[cfg(test)]
mod tests {
    use super::local_path;

    #[test]
    fn only_local_paths_are_followed() {
        assert_eq!(local_path(Some("/folders/photos")), "/folders/photos");
        for bad in [
            "//evil.example/",
            "https://evil.example/",
            "/\\evil",
            "folders",
            "",
        ] {
            assert_eq!(local_path(Some(bad)), "/", "{bad}");
        }
        assert_eq!(local_path(None), "/");
    }
}
