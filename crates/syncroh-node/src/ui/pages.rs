// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What every page loads ([`Snapshot`], from the API), the shell around a page, and the overview and
//! folder pages.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};

use super::auth::SessionId;
use super::html::{esc, url_part};
use super::layout::{Page, Shell, layout};
use super::rows::{self, Cx};
use super::{AppState, node, states};
use crate::api::ApiError;
pub(super) use crate::api::handle as ask;
use crate::api::overview::{self, Need, NeedKind};
pub(super) use crate::api::snapshot::{Snapshot, unexpected};
use crate::node::Node;

/// Loads the node and the snapshot, or the error page.
pub(super) async fn load(app: &AppState) -> Result<(Arc<Node>, Snapshot), Response> {
    let node = node(app)?;
    let snapshot = Snapshot::load(&node).await.map_err(error_page)?;
    Ok((node, snapshot))
}

pub(super) fn error_page(error: ApiError) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        super::layout::bare_page(&format!("The daemon answered: {error}")),
    )
        .into_response()
}

/// Sends a device in no cluster to the join page.
pub(super) fn needs_cluster(snapshot: &Snapshot) -> Result<(), Response> {
    if snapshot.status.in_cluster {
        Ok(())
    } else {
        Err(Redirect::to("/join").into_response())
    }
}

/// The page inside the shell; takes the session's one-time notice.
pub(super) fn finish(
    app: &AppState,
    session: SessionId,
    snapshot: &Snapshot,
    page: Page,
) -> Response {
    let flash = app
        .ui
        .with_session(session, |session| session.flash.take())
        .flatten();
    let mut go = Vec::new();
    for folder in &snapshot.status.folders {
        go.push((
            format!("Folder {}", folder.id),
            format!("/folders/{}", url_part(&folder.id)),
        ));
    }
    for device in &snapshot.devices {
        go.push((
            format!("Device {}", device.name),
            format!("/devices#device-{}", url_part(&device.name)),
        ));
    }
    let shell = Shell {
        device: snapshot.status.device.name.clone(),
        fingerprint: snapshot.status.device.fingerprint.clone(),
        in_cluster: snapshot.status.in_cluster,
        paused: snapshot.status.paused,
        folders: snapshot.status.folders.len(),
        devices: snapshot.devices.len(),
        proposals: snapshot.awaiting_me().len(),
        conflicts: snapshot.conflicts(),
        token: app.ui.form_token(session),
        at_s: snapshot.now_s,
        flash,
        go,
        invite: snapshot.admin_only("invite"),
    };
    layout(&shell, &page)
}

/// The header's search button, which opens the palette.
pub(super) const PALETTE_BUTTON: &str = "<button type=\"button\" class=\"cmd\" data-palette \
    aria-label=\"Search or run a command\"><span class=\"lo\">Search or run a command</span>\
    <kbd>/</kbd></button>";

pub(super) async fn overview_page(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (_, snapshot) = match load(&app).await {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    if let Err(response) = needs_cluster(&snapshot) {
        return response;
    }
    let token = app.ui.form_token(session);
    let mut context = Cx::new(&snapshot, &token);
    let main = overview_main(&mut context);
    let page = Page {
        nav: "overview",
        title: "Overview".to_owned(),
        path: "/".to_owned(),
        keys: String::new(),
        up: None,
        main,
    };
    finish(&app, session, &snapshot, page)
}

fn overview_main(context: &mut Cx<'_>) -> String {
    let snapshot = context.snapshot;
    let waiting = overview::needs(snapshot);
    let overall = states::overall(overview::device_state(snapshot, waiting.len()));
    let needs = needs_rows(context, &waiting);
    let (online, others) = snapshot.online();
    let mut summary: Vec<String> = snapshot
        .status
        .folders
        .iter()
        .filter(|folder| folder.pending_fetches > 0)
        .map(|folder| format!("{} fetching {}", folder.id, folder.pending_fetches))
        .collect();
    summary.push(if others == 0 {
        "no other devices".to_owned()
    } else {
        format!("{online} of {others} other devices online")
    });
    let mut out = format!(
        "<header class=\"top\"><h1>Overview</h1>{}<span class=\"sum lo\">{}</span><div \
         class=\"acts\"><button type=\"submit\" form=\"sync-form\" class=\"btn\" data-tip=\"Scan \
         every folder and pull from every connected device (s)\">Sync now <kbd>s</kbd></button>\
         {PALETTE_BUTTON}</div></header>",
        overall.focusable(),
        esc(&summary.join(" · "))
    );
    out.push_str("<div data-block=\"enrollment\">");
    if !snapshot.status.enrolled {
        out.push_str(
            "<div class=\"callout wait\"><div class=\"msg\"><b><i aria-hidden=\"true\">…</i>\
             Waiting to be added.</b> This device pinned its cluster and dials the inviting \
             device; it is added once a member brings it the cluster's log. With more than one \
             approval needed, another admin approves on its Proposals page first.</div></div>",
        );
    }
    if snapshot.status.paused {
        let _ = write!(
            out,
            "<div class=\"callout warn\"><div class=\"msg\"><b><i aria-hidden=\"true\">‖</i>Syncing \
             is paused on this device.</b> Nothing is sent or fetched. Changes made meanwhile sync \
             once you continue.</div><div class=\"acts\">{}</div></div>",
            super::layout::pause_control(true)
        );
    }
    out.push_str("</div>");
    let _ = write!(
        out,
        "<div data-block=\"needs\"><div class=\"sec\"><h2>Needs you</h2>"
    );
    if needs.is_empty() {
        out.push_str(
            "</div><div class=\"empty\"><span class=\"st ok\"><i aria-hidden=\"true\">✓</i>\
             Nothing needs you.</span></div></div>",
        );
    } else {
        let _ = write!(
            out,
            "<span class=\"badge\">{}</span></div><div class=\"att\"><table>{}</table></div></div>",
            needs.len(),
            needs.concat()
        );
    }
    out.push_str(&folders_block(context));
    out.push_str(&rows::devices_block(context, "Devices", true));
    out.push_str(&context.templates.html());
    out
}

/// The "Needs you" rows, worst first ([`overview::needs`]), each with its page and actions.
fn needs_rows(context: &mut Cx<'_>, needs: &[Need]) -> Vec<String> {
    let snapshot = context.snapshot;
    needs
        .iter()
        .map(|need| {
            let (href, controls) = match need.kind {
                NeedKind::Cluster => ("/cluster".to_owned(), Vec::new()),
                NeedKind::Conflicts => ("/conflicts".to_owned(), Vec::new()),
                NeedKind::BrokenFolder => {
                    (format!("/folders/{}", url_part(&need.subject)), Vec::new())
                }
                NeedKind::Folder => {
                    let controls = snapshot
                        .folder(&need.subject)
                        .map(|folder| super::controls::folder_controls(context, folder))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|control| control.enabled() && control.key != Some('w'))
                        .collect();
                    (format!("/folders/{}", url_part(&need.subject)), controls)
                }
                NeedKind::Proposal => {
                    let approve = snapshot
                        .awaiting_me()
                        .into_iter()
                        .find(|row| need.id == format!("proposal-{}", row.id))
                        .map(|row| super::controls::approve_control(context, row).hidden());
                    ("/proposals".to_owned(), approve.into_iter().collect())
                }
            };
            rows::need_row(&need.id, &need.subject, &href, &need.text, controls)
        })
        .collect()
}

fn folders_block(context: &mut Cx<'_>) -> String {
    let snapshot = context.snapshot;
    let mut out = format!(
        "<div data-block=\"folders\"><div class=\"sec\"><h2>Folders</h2><span \
         class=\"n\">{}</span></div>",
        snapshot.status.folders.len()
    );
    if snapshot.status.folders.is_empty() {
        out.push_str(
            "<div class=\"empty\">No folders yet. Add one in a terminal: <code>syncroh folder add \
             photos ~/Pictures</code></div></div>",
        );
        return out;
    }
    out.push_str(
        "<table><thead><tr><th class=\"c-name\">Folder</th><th class=\"c-state\">State</th><th \
         class=\"lo\">Path</th><th>Shared with</th><th>Notes</th></tr></thead><tbody>",
    );
    for folder in &snapshot.status.folders {
        out.push_str(&rows::folder_row(context, folder));
    }
    out.push_str("</tbody></table></div>");
    out
}

pub(super) async fn folders(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (_, snapshot) = match load(&app).await {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    if let Err(response) = needs_cluster(&snapshot) {
        return response;
    }
    let token = app.ui.form_token(session);
    let mut context = Cx::new(&snapshot, &token);
    let mut main = format!(
        "<header class=\"top\"><h1>Folders</h1><span class=\"sum lo\">on this device</span><div \
         class=\"acts\">{PALETTE_BUTTON}</div></header>"
    );
    main.push_str(&folders_block(&mut context));
    main.push_str(&context.templates.html());
    let page = Page {
        nav: "folders",
        title: "Folders".to_owned(),
        path: "/folders".to_owned(),
        keys: String::new(),
        up: Some("/".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}
