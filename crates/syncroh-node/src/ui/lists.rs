// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The list pages: devices, proposals, conflicts, trash and the read-only cluster spec.

use std::fmt::Write as _;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::response::Response;

use super::AppState;
use super::auth::SessionId;
use super::html::{esc, fingerprint_groups, span, url_part};
use super::layout::Page;
use super::pages::{PALETTE_BUTTON, ask, error_page, finish, load, needs_cluster, unexpected};
use super::rows::{self, Cx};
use crate::api::{Command, Reply, fingerprint_text};
use crate::spec_text::render;

/// The `start` query parameter of a paged list.
fn start(query: &[(String, String)]) -> usize {
    query
        .iter()
        .find(|(key, _)| key == "start")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0)
}

fn header(title: &str, sum: &str) -> String {
    format!(
        "<header class=\"top\"><h1>{}</h1><span class=\"sum lo\">{}</span><div \
         class=\"acts\">{PALETTE_BUTTON}</div></header>",
        esc(title),
        esc(sum)
    )
}

/// A "Next page" link when the listing has more rows.
fn next_link(path: &str, next: Option<usize>) -> String {
    next.map(|next| {
        format!(
            "<p><a class=\"btn\" href=\"{}?start={next}\">Next page</a></p>",
            esc(path)
        )
    })
    .unwrap_or_default()
}

macro_rules! loaded {
    ($app:expr) => {
        match load(&$app).await {
            Ok(loaded) => match needs_cluster(&loaded.1) {
                Ok(()) => loaded,
                Err(response) => return response,
            },
            Err(response) => return response,
        }
    };
}

pub(super) async fn devices(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (_, snapshot) = loaded!(app);
    let token = app.ui.form_token(session);
    let mut context = Cx::new(&snapshot, &token);
    let mut main = header("Devices", "in the cluster spec");
    main.push_str(&rows::devices_block(&mut context, "Devices", false));
    main.push_str(&context.templates.html());
    let page = Page {
        nav: "devices",
        title: "Devices".to_owned(),
        path: "/devices".to_owned(),
        keys: String::new(),
        up: Some("/".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}

pub(super) async fn proposals(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (_, snapshot) = loaded!(app);
    let token = app.ui.form_token(session);
    let mut context = Cx::new(&snapshot, &token);
    let approvals = snapshot.approvals();
    let mut main = header(
        "Proposals",
        &format!("changes that wait for more admins' approvals · this cluster needs {approvals}"),
    );
    main.push_str("<div data-block=\"proposals\">");
    if snapshot.proposals.is_empty() {
        main.push_str("<div class=\"empty\">No open proposals.</div>");
    } else {
        main.push_str(
            "<table><thead><tr><th class=\"c-name\">Proposer</th><th>Change</th><th>Approvals\
             </th><th class=\"lo\">Expires</th><th></th></tr></thead><tbody>",
        );
        for row in &snapshot.proposals {
            let approve = super::controls::approve_control(&mut context, row);
            let keys = approve
                .key_hint()
                .filter(|_| approve.enabled())
                .unwrap_or_default();
            let _ = write!(
                main,
                "<tr data-row tabindex=\"-1\" data-id=\"proposal-{}\" data-keys=\"{}\"><td \
                 class=\"c-name\"><span class=\"name\">{}</span></td><td class=\"grow\">{}</td><td \
                 class=\"dim\">{} of {}</td><td class=\"dim lo\">in {}</td><td \
                 class=\"r\">{approve}</td></tr>",
                esc(&row.id.to_string()),
                esc(&keys),
                esc(&row.proposer),
                esc(&snapshot.proposal_summary(row)),
                row.approvals,
                row.required,
                span(row.expires_s.saturating_sub(snapshot.now_s)),
            );
        }
        main.push_str("</tbody></table>");
    }
    main.push_str("</div>");
    main.push_str(&context.templates.html());
    let page = Page {
        nav: "proposals",
        title: "Proposals".to_owned(),
        path: "/proposals".to_owned(),
        keys: String::new(),
        up: Some("/".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}

pub(super) async fn conflicts(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let (node, snapshot) = loaded!(app);
    let (copies, next) = match ask(
        &node,
        Command::ConflictList {
            start: start(&query),
        },
    )
    .await
    {
        Ok(Reply::Conflicts { rows, next }) => (rows, next),
        Ok(other) => return error_page(unexpected(other)),
        Err(error) => return error_page(error),
    };
    let mut main = header(
        "Conflicts",
        "both versions are kept; delete the copy you do not want",
    );
    main.push_str("<div data-block=\"conflicts\">");
    if copies.is_empty() {
        main.push_str(
            "<div class=\"empty\"><span class=\"st ok\"><i aria-hidden=\"true\">✓</i>No conflict \
             copies.</span></div>",
        );
    } else {
        main.push_str(
            "<table><thead><tr><th class=\"c-name\">Folder</th><th>Conflict copy</th></tr>\
             </thead><tbody>",
        );
        for copy in &copies {
            let href = format!("/folders/{}#conflicts", url_part(&copy.folder));
            let _ = write!(
                main,
                "<tr data-row tabindex=\"-1\" data-id=\"conflict-{}-{}\" data-href=\"{}\" \
                 data-keys=\"↵ Open folder\"><td class=\"c-name\"><a class=\"name\" \
                 href=\"{}\">{}</a></td><td class=\"grow mono\">{}</td></tr>",
                esc(&copy.folder),
                esc(&copy.path),
                esc(&href),
                esc(&href),
                esc(&copy.folder),
                esc(&copy.path)
            );
        }
        main.push_str("</tbody></table>");
        main.push_str(&next_link("/conflicts", next));
    }
    main.push_str("</div>");
    let page = Page {
        nav: "conflicts",
        title: "Conflicts".to_owned(),
        path: "/conflicts".to_owned(),
        keys: String::new(),
        up: Some("/".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}

pub(super) async fn trash_index(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (_, snapshot) = loaded!(app);
    let mut main = header("Trash", "replaced and deleted files each folder keeps");
    main.push_str("<div data-block=\"trash\">");
    if snapshot.status.folders.is_empty() {
        main.push_str("<div class=\"empty\">No folders, so no trash.</div>");
    } else {
        main.push_str("<table><tbody>");
        for folder in &snapshot.status.folders {
            let href = format!("/trash/{}", url_part(&folder.id));
            let _ = write!(
                main,
                "<tr data-row tabindex=\"-1\" data-id=\"trash-{}\" data-href=\"{}\" \
                 data-keys=\"↵ Open\"><td class=\"c-name\"><a class=\"name\" href=\"{}\">{}</a>\
                 </td><td class=\"grow mono dim\">{}/.syncroh/trash</td></tr>",
                esc(&folder.id),
                esc(&href),
                esc(&href),
                esc(&folder.id),
                esc(&folder.path.display().to_string())
            );
        }
        main.push_str("</tbody></table>");
    }
    main.push_str("</div>");
    let page = Page {
        nav: "trash",
        title: "Trash".to_owned(),
        path: "/trash".to_owned(),
        keys: String::new(),
        up: Some("/".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}

pub(super) async fn trash(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(folder): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let (node, snapshot) = loaded!(app);
    let command = Command::TrashList {
        folder: folder.clone(),
        start: start(&query),
    };
    let (rows, next) = match ask(&node, command).await {
        Ok(Reply::Trash { rows, next }) => (rows, next),
        Ok(other) => return error_page(unexpected(other)),
        Err(error) => return error_page(error),
    };
    let token = app.ui.form_token(session);
    let mut context = Cx::new(&snapshot, &token);
    let path = format!("/trash/{}", url_part(&folder));
    let mut main = format!(
        "<header class=\"top\"><h1><a href=\"/trash\">Trash</a> <span class=\"dim\">/</span> {}\
         </h1><span class=\"sum lo\">kept for the folder's trash_days, then removed</span><div \
         class=\"acts\">{PALETTE_BUTTON}</div></header><div data-block=\"trash\">",
        esc(&folder)
    );
    if rows.is_empty() {
        main.push_str("<div class=\"empty\">The trash is empty.</div>");
    } else {
        main.push_str(&rows::trash_table(&mut context, &folder, &rows));
        main.push_str(&next_link(&path, next));
    }
    main.push_str("</div>");
    let page = Page {
        nav: "trash",
        title: format!("Trash of {folder}"),
        path,
        keys: String::new(),
        up: Some("/trash".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}

pub(super) async fn cluster(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (node, snapshot) = loaded!(app);
    let status = match ask(&node, Command::ClusterStatus).await {
        Ok(Reply::ClusterStatus(status)) => Some(status),
        Ok(other) => return error_page(unexpected(other)),
        Err(_) if !snapshot.status.enrolled => None,
        Err(error) => return error_page(error),
    };
    let root = fingerprint_text(&node.head_root());
    let mut main = header(
        "Cluster spec",
        "read-only here; change it with syncroh cluster export, diff and apply",
    );
    main.push_str("<div data-block=\"cluster\">");
    for warning in crate::api::overview::cluster_warnings(&snapshot.status) {
        let (class, glyph) = if warning.bad {
            ("bad", "✕")
        } else {
            ("warn", "!")
        };
        let _ = write!(
            main,
            "<div class=\"callout {class}\"><div class=\"msg\"><b><i aria-hidden=\"true\">\
             {glyph}</i>{}</b> {}</div></div>",
            esc(warning.title),
            esc(&warning.detail)
        );
    }
    main.push_str("<dl class=\"facts wide\">");
    if let Some(status) = &status {
        let _ = write!(
            main,
            "<dt>Cluster</dt><dd>{}</dd><dt>Head</dt><dd class=\"mono\">{}</dd>",
            esc(&status.cluster_name),
            esc(&status.head),
        );
        if !status.other_heads.is_empty() {
            let _ = write!(
                main,
                "<dt>Conflicting</dt><dd class=\"mono\">{}</dd>",
                esc(&status.other_heads.join(", "))
            );
        }
        let _ = write!(
            main,
            "<dt>Log</dt><dd>{} entries</dd><dt>Admins</dt><dd>{}</dd><dt>Approvals</dt><dd>{}\
             </dd>",
            status.entries,
            esc(&status.admins.join(", ")),
            snapshot.approvals()
        );
    }
    main.push_str(
        "<dt>Root</dt><dd>The fingerprint a device that joins with the 12 words compares.</dd></dl>",
    );
    main.push_str(&fingerprint_groups(&root, ""));
    if let Some(spec) = &snapshot.spec {
        let _ = write!(
            main,
            "<div class=\"sec\"><h2>cluster.toml</h2><span class=\"note\">as syncroh cluster \
             export writes it</span></div><pre class=\"spec mono\">{}</pre>",
            esc(&render(spec))
        );
        for policy in &spec.policies {
            let _ = write!(
                main,
                "<div class=\"sec\"><h2>{}</h2></div><pre class=\"spec mono\">{}</pre>",
                esc(&policy.name),
                esc(&policy.source)
            );
        }
    } else {
        main.push_str("<div class=\"empty\">This device holds no cluster log yet.</div>");
    }
    main.push_str("</div>");
    let page = Page {
        nav: "cluster",
        title: "Cluster spec".to_owned(),
        path: "/cluster".to_owned(),
        keys: String::new(),
        up: Some("/".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}
