// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder's page: its state, the decision it waits for, its held, unsent and out-of-sync
//! paths, conflicts, newest trash and members.

use std::fmt::Write as _;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::auth::SessionId;
use super::html::{Control, count, esc, paths_list, url_part};
use super::layout::Page;
use super::pages::{ask, error_page, finish, load, needs_cluster, unexpected};
use super::rows::{self, Cx};
use super::{AppState, states};
use crate::api::folder_rows::RUNNING;
use crate::api::overview;
use crate::api::{Command, ConflictRow, FolderRow, PathSample, Reply, TrashRow, folder_page};

pub(super) async fn folder(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(id): Path<String>,
) -> Response {
    let (node, snapshot) = match load(&app).await {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    if let Err(response) = needs_cluster(&snapshot) {
        return response;
    }
    let Some(folder) = snapshot.folder(&id) else {
        return (
            StatusCode::NOT_FOUND,
            super::layout::bare_page("This device runs no such folder."),
        )
            .into_response();
    };
    let conflicts = match collect_pages(|start| {
        let node = node.clone();
        async move {
            match ask(&node, Command::ConflictList { start }).await {
                Ok(Reply::Conflicts { rows, next }) => Ok((rows, next)),
                Ok(other) => Err(error_page(unexpected(other))),
                Err(error) => Err(error_page(error)),
            }
        }
    })
    .await
    {
        Ok(rows) => rows,
        Err(response) => return response,
    };
    let trash = match collect_pages(|start| {
        let (node, folder, folder_state) = (node.clone(), id.clone(), folder.state.clone());
        async move {
            match ask(&node, Command::TrashList { folder, start }).await {
                Ok(Reply::Trash { rows, next }) => Ok((rows, next)),
                Ok(other) => Err(error_page(unexpected(other))),
                // A paused or stopped folder is not open, so its trash cannot be read; its page
                // still says why.
                Err(_) if folder_state != RUNNING => Ok((Vec::new(), None)),
                Err(error) => Err(error_page(error)),
            }
        }
    })
    .await
    {
        Ok(rows) => rows,
        Err(response) => return response,
    };
    let token = app.ui.form_token(session);
    let mut context = Cx::new(&snapshot, &token);
    let main = folder_main(&mut context, folder, &conflicts, trash);
    let page = Page {
        nav: "folders",
        title: folder.id.clone(),
        path: folder_page(&folder.id),
        keys: String::new(),
        up: Some("/folders".to_owned()),
        main,
    };
    finish(&app, session, &snapshot, page)
}

fn folder_main(
    context: &mut Cx<'_>,
    folder: &FolderRow,
    conflicts: &[ConflictRow],
    mut trash: Vec<TrashRow>,
) -> String {
    let controls = super::controls::folder_controls(context, folder);
    let find = |key: char| controls.iter().find(|control| control.key == Some(key));
    let mut out = format!(
        "<header class=\"top\"><h1><a href=\"/folders\">Folders</a> <span class=\"dim\">/</span> \
         {}</h1>{}<span class=\"sum lo mono\">{}</span><div class=\"acts\">",
        esc(&folder.id),
        states::folder(folder).focusable(),
        esc(&folder.path.display().to_string())
    );
    for key in ['w', 'o'] {
        if let Some(control) = find(key) {
            out.push_str(&control.to_string());
        }
    }
    let _ = write!(
        out,
        "<button type=\"button\" class=\"cmd short\" data-palette aria-label=\"Search or run a \
         command\"><kbd>/</kbd></button></div></header><div data-block=\"folder\">"
    );
    out.push_str(&folder_callout(folder, find('r'), find('x')));
    let folder_conflicts: Vec<String> = conflicts
        .iter()
        .filter(|row| row.folder == folder.id)
        .map(|row| row.path.clone())
        .collect();
    let trash_count = trash.len();
    let trash_href = format!("/trash/{}", url_part(&folder.id));
    let chip = |name: &str, n: usize, anchor: &str, zero_tip: &str| {
        if n > 0 {
            format!("<a class=\"chip\" href=\"#{anchor}\">{name} <b>{n}</b></a>")
        } else {
            format!(
                "<span class=\"chip zero\" tabindex=\"0\" data-tip=\"{}\">{name} <b>0</b></span>",
                esc(zero_tip)
            )
        }
    };
    let _ = write!(
        out,
        "<nav class=\"chips\" aria-label=\"Sections\">{}{}{}{}{}<a class=\"chip\" \
         href=\"{trash_href}\">Trash <b>{trash_count}</b></a>{}</nav>",
        chip(
            "Held deletes",
            folder.held_deletes.count,
            "held",
            "Deletes the delete guard holds until you decide."
        ),
        chip(
            "Conflicts",
            folder_conflicts.len(),
            "conflicts",
            "Both versions of a clashing edit are kept as a conflict copy."
        ),
        chip(
            "Not sent",
            folder.unsent.count,
            "unsent",
            "Edits this device may not send: receive-only, or refused by a policy rule."
        ),
        chip(
            "Out of sync",
            folder.out_of_sync.count,
            "out-of-sync",
            "Only a send-only folder can be out of sync."
        ),
        chip(
            "Not stored",
            folder.not_stored_count(),
            "not-stored",
            "Files this device cannot store, because of their names for example."
        ),
        chip(
            "Members",
            folder.acks.len(),
            "members",
            "No other device shares this folder."
        ),
    );
    for (anchor, title, sample, note) in [
        (
            "held",
            "Held deletes",
            &folder.held_deletes,
            "deleted, not sent",
        ),
        (
            "unsent",
            "Not sent",
            &folder.unsent,
            "kept on this device only",
        ),
        (
            "waiting",
            "Waiting for a scan",
            &folder.waiting_scan,
            "an incoming edit waits until this device holds the file",
        ),
        (
            "out-of-sync",
            "Out of sync",
            &folder.out_of_sync,
            "incoming changes this send-only device did not apply",
        ),
    ] {
        out.push_str(&paths_section(anchor, title, sample, note));
    }
    for (index, row) in folder.not_stored.iter().enumerate() {
        let anchor = if index == 0 { "not-stored" } else { "" };
        out.push_str(&paths_section(
            anchor,
            "Not stored",
            &row.paths,
            &esc(&row.why.note()).to_string(),
        ));
    }
    if !folder_conflicts.is_empty() {
        let _ = write!(
            out,
            "<div class=\"sec\" id=\"conflicts\"><h2>Conflicts</h2><span class=\"n\">{}</span><span \
             class=\"note\">both versions are kept; delete the copy you do not want</span></div>{}",
            folder_conflicts.len(),
            paths_list(&folder_conflicts, 0)
        );
    }
    // `TrashList` arrives oldest first; reversing before sorting keeps newer same-second
    // entries ahead of older ones.
    trash.reverse();
    trash.sort_by_key(|row| std::cmp::Reverse(row.trashed_at_s));
    let newest: Vec<TrashRow> = trash.into_iter().take(3).collect();
    let _ = write!(
        out,
        "<div class=\"sec\"><h2>Trash</h2><span class=\"n\">{trash_count}</span><span \
         class=\"note\">{}</span><div class=\"acts\"><a class=\"btn\" href=\"{trash_href}\">All \
         trash</a></div></div>",
        if newest.is_empty() {
            "empty"
        } else {
            "the newest"
        }
    );
    if !newest.is_empty() {
        out.push_str(&rows::trash_table(context, &folder.id, &newest));
    }
    out.push_str(&rows::members_block(context, folder));
    out.push_str("</div>");
    out.push_str(&context.templates.html());
    out
}

/// The paths in some state under a heading, or nothing when there are none. `note` is HTML.
fn paths_section(anchor: &str, title: &str, sample: &PathSample, note: &str) -> String {
    if sample.count == 0 {
        return String::new();
    }
    let shown = if sample.count > sample.sample.len() {
        format!(" · the first {}", sample.sample.len())
    } else {
        String::new()
    };
    let id = if anchor.is_empty() {
        String::new()
    } else {
        format!(" id=\"{anchor}\"")
    };
    format!(
        "<div class=\"sec\"{id}><h2>{title}</h2><span class=\"n\">{}</span><span \
         class=\"note\">{note}{shown}</span></div>{}",
        sample.count,
        paths_list(&sample.sample, sample.count - sample.sample.len())
    )
}

/// The callout over a folder that needs a decision or is not syncing.
fn folder_callout(
    folder: &FolderRow,
    resume: Option<&Control>,
    reject: Option<&Control>,
) -> String {
    let n = folder.held_deletes.count;
    let (class, glyph, title, text) = match overview::held(folder) {
        Some(overview::Held::Local) => (
            "warn",
            "!",
            "The delete guard paused this folder.",
            format!(
                "{} deleted here. Nothing has been sent to {}.",
                if n == 1 {
                    "1 file was".to_owned()
                } else {
                    format!("{n} files were")
                },
                rows::names_or(&folder.shared_with, "any other device")
            ),
        ),
        Some(overview::Held::Incoming) => (
            "warn",
            "!",
            "The delete guard paused this folder.",
            format!(
                "Other devices deleted {}. Nothing was deleted here yet.",
                count(n, "file")
            ),
        ),
        None if overview::broken(folder) => (
            "bad",
            "■",
            "This folder does not sync.",
            overview::reason(folder).to_owned(),
        ),
        None if folder.state.starts_with("paused:") => (
            "warn",
            "‖",
            "This folder is paused.",
            overview::reason(folder).to_owned(),
        ),
        None => return String::new(),
    };
    let mut out = format!(
        "<div class=\"callout {class}\"><div class=\"msg\"><b><i aria-hidden=\"true\">{glyph}</i>\
         {title}</b> {}</div><div class=\"acts\">",
        esc(&text)
    );
    for control in [resume, reject].into_iter().flatten() {
        out.push_str(&control.to_string());
    }
    out.push_str("</div></div>");
    out
}

/// Walks every page of a paged API list (`ConflictList`, `TrashList`) from `start = 0`.
async fn collect_pages<T, E, F, Fut>(mut fetch: F) -> Result<Vec<T>, E>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<(Vec<T>, Option<usize>), E>>,
{
    let mut all = Vec::new();
    let mut start = Some(0);
    while let Some(from) = start {
        let (rows, next) = fetch(from).await?;
        all.extend(rows);
        start = next;
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::collect_pages;

    #[tokio::test]
    async fn collects_every_page_in_order() {
        let pages: [&[i32]; 3] = [&[1, 2], &[3, 4], &[5]];
        let all: Vec<i32> = collect_pages(|start| async move {
            let index = start / 2;
            let rows = pages[index].to_vec();
            let next = (index + 1 < pages.len()).then_some(start + rows.len());
            Ok::<_, ()>((rows, next))
        })
        .await
        .unwrap();
        assert_eq!(all, vec![1, 2, 3, 4, 5]);
    }
}
