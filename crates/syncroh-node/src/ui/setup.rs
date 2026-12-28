// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pairing in the UI: `/invite` on an admin device (link, 12 words and a QR code, M3
//! decisions 11-13) and `/join` on a device in no cluster (link, or words then the root
//! fingerprint to compare). The link, words and QR code are only in the answer to the POST
//! that makes the invite; the session keeps the device name and expiry, so `/invite` shows
//! that an invite is open without showing its secret again. The secret is never logged.

use std::fmt::Write as _;

use axum::Extension;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use qrcode::QrCode;
use qrcode::render::svg;

use super::actions::done;
use super::auth::{FormFields, PendingJoin, SessionId, ShownInvite};
use super::html::{esc, fingerprint_groups, short_fingerprint, token_field};
use super::layout::Page;
use super::pages::{PALETTE_BUTTON, Snapshot, ask, finish, load};
use super::{AppState, node};
use crate::api::{Command, Reply};
use crate::pairing::INVITE_LIFETIME;

/// The invite link as an SVG QR code, dark on light; `None` when too long for one.
fn qr_svg(link: &str) -> Option<String> {
    let code = QrCode::new(link.as_bytes()).ok()?;
    let svg = code
        .render::<svg::Color>()
        .quiet_zone(false)
        .module_dimensions(1, 1)
        .build();
    // Inline SVG in HTML needs no XML declaration.
    Some(match svg.find("<svg") {
        Some(start) => svg[start..].to_owned(),
        None => svg,
    })
}

pub(super) async fn invite_page(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let (_, snapshot) = match load(&app).await {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    if !snapshot.status.in_cluster {
        return Redirect::to("/join").into_response();
    }
    let fresh = query.iter().any(|(key, _)| key == "new");
    let shown = app
        .ui
        .with_session(session, |session| {
            if fresh
                || session
                    .invite
                    .as_ref()
                    .is_some_and(|invite| invite.expires_s <= snapshot.now_s)
            {
                session.invite = None;
            }
            session.invite.clone()
        })
        .flatten();
    let token = app.ui.form_token(session);
    let main = match shown {
        Some(invite) => invite_view(&snapshot, &invite, None),
        None => invite_form(&snapshot, &token),
    };
    finish(&app, session, &snapshot, invite_page_with(main))
}

fn invite_page_with(main: String) -> Page {
    Page {
        nav: "devices",
        title: "Invite a device".to_owned(),
        path: "/invite".to_owned(),
        keys: String::new(),
        up: Some("/devices".to_owned()),
        main,
    }
}

/// What the new device needs, shown once.
struct NewInviteSecret {
    link: String,
    words: Vec<String>,
}

fn invite_form(snapshot: &Snapshot, token: &str) -> String {
    let mut out = format!(
        "<header class=\"top\"><h1>Invite a device</h1><span class=\"sum lo\">a link, 12 words \
         and a QR code, valid once for {} minutes</span><div class=\"acts\">{PALETTE_BUTTON}</div>\
         </header>",
        INVITE_LIFETIME.as_secs() / 60
    );
    if let Err(why) = snapshot.admin_only("invite") {
        let _ = write!(out, "<div class=\"empty\">{}</div>", esc(&why));
        return out;
    }
    let _ = write!(
        out,
        "<form class=\"form\" method=\"post\" action=\"/invite\">{}<label class=\"field-row\">\
         <span>Name in the cluster</span><input name=\"name\" required autofocus maxlength=\"64\" \
         pattern=\"[A-Za-z0-9._\\-]+\" placeholder=\"tablet\" autocomplete=\"off\"></label>",
        token_field(token)
    );
    let mut folders: Vec<&str> = snapshot
        .status
        .folders
        .iter()
        .map(|folder| folder.id.as_str())
        .collect();
    if let Some(spec) = &snapshot.spec {
        for entry in &spec.folders {
            if !folders.contains(&entry.id.as_str()) {
                folders.push(&entry.id);
            }
        }
    }
    if !folders.is_empty() {
        out.push_str("<fieldset class=\"checks\"><legend>Folders to share with it</legend>");
        for id in folders {
            let _ = write!(
                out,
                "<label><input type=\"checkbox\" name=\"folder\" value=\"{}\"> {}</label>",
                esc(id),
                esc(id)
            );
        }
        out.push_str("</fieldset>");
    }
    let approvals = snapshot.approvals();
    if approvals > 1 {
        let _ = write!(
            out,
            "<p class=\"dim\">This cluster needs {approvals} approvals: after the device pairs, \
             {} must approve on its Proposals page.</p>",
            esc(&snapshot.other_admins())
        );
    }
    out.push_str(
        "<div class=\"acts left\"><button type=\"submit\" class=\"btn pri\">Make the invite\
         </button><a class=\"btn\" href=\"/devices\">Cancel</a></div></form>",
    );
    out
}

/// An open invite; its link, words and QR code only when `secret` is given.
fn invite_view(
    snapshot: &Snapshot,
    invite: &ShownInvite,
    secret: Option<&NewInviteSecret>,
) -> String {
    let name = &invite.name;
    let shares = if invite.folders.is_empty() {
        "it will share no folder yet".to_owned()
    } else {
        format!(
            "it will share {}",
            super::rows::names_or(&invite.folders, "")
        )
    };
    let mut out = format!(
        "<header class=\"top\"><h1>Invite {}</h1><span class=\"sum lo\">{}</span><div \
         class=\"acts\"><a class=\"btn\" href=\"/invite?new=1\">New invite</a><a class=\"btn\" \
         href=\"/devices\">Close <kbd>Esc</kbd></a></div></header>",
        esc(name),
        esc(&shares),
    );
    match secret {
        Some(secret) => out.push_str(&secret_view(secret)),
        None => out.push_str(
            "<div class=\"callout\"><div class=\"msg\">The link, the words and the QR code are \
             shown only once, when the invite is made. If they are lost, make a new invite; this \
             one stays open until it expires.</div></div>",
        ),
    }
    let left = invite.expires_s.saturating_sub(snapshot.now_s);
    let _ = write!(
        out,
        "<div class=\"ttl\"><div class=\"bar\" aria-hidden=\"true\"><i></i></div>\
         <span role=\"timer\" data-expires=\"{}\" data-lifetime=\"{}\">Expires in <b>{}:{:02}</b>\
         </span></div><p class=\"dim\">On {}, scan the code or open the link, or type the words \
         on its Join page. ",
        invite.expires_s,
        INVITE_LIFETIME.as_secs(),
        left / 60,
        left % 60,
        esc(name)
    );
    let approvals = snapshot.approvals();
    if approvals > 1 {
        let _ = write!(
            out,
            "After it pairs, {} must approve: this cluster needs {approvals} approvals.",
            esc(&snapshot.other_admins())
        );
    } else {
        out.push_str("It is added to the cluster as soon as it pairs.");
    }
    let _ = write!(
        out,
        " Leaving this page keeps the invite open until it expires, but does not show its link \
         and words again.</p><details><summary>Cluster \
         fingerprint, to compare if {} typed the words</summary>{}</details>",
        esc(name),
        fingerprint_groups(&invite.root, "small")
    );
    out
}

/// The QR code, link and words of a new invite.
fn secret_view(secret: &NewInviteSecret) -> String {
    let qr = match qr_svg(&secret.link) {
        Some(svg) => format!(
            "<div class=\"qr\" role=\"img\" aria-label=\"QR code of the invite link\">{svg}</div>"
        ),
        None => "<div class=\"qr none\">The link is too long for a QR code; use the link or the \
                 words.</div>"
            .to_owned(),
    };
    let mut out = format!(
        "<div class=\"inv\">{qr}<div><div class=\"lab\"><span>Link</span><button type=\"button\" \
         class=\"btn\" data-copy=\"invite-link\" data-key=\"c\" data-label=\"Copy the invite \
         link\">Copy link <kbd>c</kbd></button></div><div class=\"field mono\" \
         id=\"invite-link\">{}</div><div class=\"lab gap\"><span>12 words</span><button \
         type=\"button\" class=\"btn\" data-copy=\"invite-words\" data-key=\"w\" \
         data-label=\"Copy the invite words\">Copy words <kbd>w</kbd></button></div><ol \
         class=\"words mono\" id=\"invite-words\">",
        esc(&secret.link)
    );
    for word in &secret.words {
        let _ = write!(out, "<li>{}</li>", esc(word));
    }
    out.push_str("</ol></div></div>");
    out
}

pub(super) async fn invite(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    let node = match node(&app) {
        Ok(node) => node,
        Err(response) => return response,
    };
    let name = fields.get("name").unwrap_or_default().trim().to_owned();
    let folders = fields.all("folder");
    let command = Command::DeviceInvite {
        name: name.clone(),
        folders: folders.clone(),
    };
    match ask(&node, command).await {
        Ok(Reply::Invite {
            link,
            words,
            root,
            expires_s,
        }) => {
            let shown = ShownInvite {
                name,
                folders,
                root,
                expires_s,
            };
            app.ui.with_session(session, |session| {
                session.invite = Some(shown.clone());
            });
            let (_, snapshot) = match load(&app).await {
                Ok(loaded) => loaded,
                Err(response) => return response,
            };
            let secret = NewInviteSecret { link, words };
            let main = invite_view(&snapshot, &shown, Some(&secret));
            finish(&app, session, &snapshot, invite_page_with(main))
        }
        Ok(other) => done(
            &app,
            session,
            false,
            format!("Unexpected answer: {other:?}"),
            "/invite",
        ),
        Err(error) => done(&app, session, false, error.message, "/invite"),
    }
}

pub(super) async fn join_page(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let (_, snapshot) = match load(&app).await {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    if snapshot.status.in_cluster {
        return Redirect::to("/").into_response();
    }
    let pending = app
        .ui
        .with_session(session, |session| session.join.clone())
        .flatten();
    let token = app.ui.form_token(session);
    let page = Page {
        nav: "join",
        title: "Join a cluster".to_owned(),
        path: "/join".to_owned(),
        keys: "Tab Next field|Space Next word".to_owned(),
        up: None,
        main: join_main(&token, pending.as_ref()),
    };
    finish(&app, session, &snapshot, page)
}

fn join_main(token: &str, pending: Option<&PendingJoin>) -> String {
    let mut out = String::from(
        "<header class=\"top\"><h1>Join a cluster</h1><span class=\"sum\">Run <b>Invite a \
         device</b> on a device that is already in the cluster, then enter what it shows.</span>\
         </header><ol class=\"steps\">",
    );
    match pending {
        None => {
            let _ = write!(
                out,
                "<li class=\"now\"><div class=\"no\" aria-hidden=\"true\">1</div><div><h3>Enter \
                 the invite</h3><form method=\"post\" action=\"/join\" class=\"join\">{}<input \
                 class=\"field mono\" name=\"link\" autocomplete=\"off\" spellcheck=\"false\" \
                 autofocus aria-label=\"Invite link\" placeholder=\"Paste an invite link: \
                 syncroh://join?…\"><div class=\"or\">or type the 12 words</div><div class=\"words \
                 mono\">",
                token_field(token)
            );
            for index in 1..=12 {
                let _ = write!(
                    out,
                    "<label><input name=\"word\" autocomplete=\"off\" spellcheck=\"false\" \
                     autocapitalize=\"none\" aria-label=\"Word {index}\"></label>"
                );
            }
            out.push_str(
                "</div><div class=\"acts left\"><button type=\"submit\" class=\"btn pri\">Join\
                 </button></div></form></div></li><li class=\"todo\"><div class=\"no\" \
                 aria-hidden=\"true\">2</div><div><h3>Compare the cluster fingerprint</h3><p>Only \
                 when you typed the words; a link carries the fingerprint.</p></div></li>",
            );
        }
        Some(pending) => {
            let _ = write!(
                out,
                "<li class=\"done\"><div class=\"no\" aria-hidden=\"true\">✓</div><div><h3>Enter \
                 the invite</h3><p><span class=\"st ok\"><i aria-hidden=\"true\">✓</i>12 words, \
                 checksum right · paired with sha384:{}</span></p></div></li><li \
                 class=\"now\"><div class=\"no\" aria-hidden=\"true\">2</div><div><h3>Compare the \
                 cluster fingerprint</h3><p>You typed the words, so check that this is the right \
                 cluster. The inviting device shows the same 24 groups on its invite page and its \
                 Cluster spec page.</p>{}<div class=\"acts left\"><form method=\"post\" \
                 action=\"/join/confirm\">{}<button type=\"submit\" class=\"btn pri\">They match: \
                 join</button></form><form method=\"post\" action=\"/join/stop\">{}<button \
                 type=\"submit\" class=\"btn dng\">They differ: stop</button></form></div><p \
                 class=\"dim small\">Answer within 2 minutes of pairing.</p></div></li>",
                esc(&short_fingerprint(&pending.inviter)),
                fingerprint_groups(&pending.root, ""),
                token_field(token),
                token_field(token)
            );
        }
    }
    out.push_str(
        "<li class=\"todo\"><div class=\"no\" aria-hidden=\"true\">3</div><div><h3>Wait to be \
         added</h3><p>After you join, this device dials the inviting device and is added. When the \
         cluster needs more than one approval, another admin approves on its Proposals page \
         first; this page then turns into the overview.</p></div></li></ol>",
    );
    out
}

pub(super) async fn join(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(fields): Extension<FormFields>,
) -> Response {
    let node = match node(&app) {
        Ok(node) => node,
        Err(response) => return response,
    };
    let link = fields.get("link").unwrap_or_default().trim().to_owned();
    let link_or_words = if link.is_empty() {
        let words: Vec<String> = fields
            .all("word")
            .iter()
            .flat_map(|word| {
                word.split_whitespace()
                    .map(str::to_lowercase)
                    .collect::<Vec<_>>()
            })
            .collect();
        words.join(" ")
    } else {
        link
    };
    if link_or_words.is_empty() {
        return done(
            &app,
            session,
            false,
            "Paste the invite link or type the 12 words.".to_owned(),
            "/join",
        );
    }
    match ask(&node, Command::DeviceJoin { link_or_words }).await {
        Ok(reply @ Reply::Joined { .. }) => joined(&app, session, reply),
        Ok(Reply::ConfirmRoot { root, inviter, .. }) => {
            app.ui.with_session(session, |session| {
                session.join = Some(PendingJoin { root, inviter });
            });
            Redirect::to("/join").into_response()
        }
        Ok(other) => done(
            &app,
            session,
            false,
            format!("Unexpected answer: {other:?}"),
            "/join",
        ),
        Err(error) => done(&app, session, false, error.message, "/join"),
    }
}

fn joined(app: &AppState, session: SessionId, reply: Reply) -> Response {
    let Reply::Joined { root, proposal } = reply else {
        return done(
            app,
            session,
            false,
            format!("Unexpected answer: {reply:?}"),
            "/join",
        );
    };
    app.ui.with_session(session, |session| session.join = None);
    let mut text = format!(
        "Joined the cluster with root sha384:{}. This device now dials the inviting device to be \
         added.",
        short_fingerprint(&root)
    );
    if proposal.is_some() {
        text.push_str(" The change waits for another admin's approval first.");
    }
    done(app, session, true, text, "/")
}

pub(super) async fn confirm(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    let node = match node(&app) {
        Ok(node) => node,
        Err(response) => return response,
    };
    let pending = app
        .ui
        .with_session(session, |session| session.join.clone())
        .flatten();
    let Some(pending) = pending else {
        return Redirect::to("/join").into_response();
    };
    match ask(&node, Command::DeviceJoinConfirm { root: pending.root }).await {
        Ok(reply) => joined(&app, session, reply),
        Err(error) => {
            app.ui.with_session(session, |session| session.join = None);
            done(&app, session, false, error.message, "/join")
        }
    }
}

pub(super) async fn stop(
    State(app): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Response {
    app.ui.with_session(session, |session| session.join = None);
    done(
        &app,
        session,
        true,
        "Stopped: nothing was written here. The inviting device may already list this device; \
         ask an admin to remove it, then make a new invite."
            .to_owned(),
        "/join",
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_qr_code_is_inline_svg() {
        let svg = super::qr_svg("syncroh://join?s=ABC&r=DEF&a=GHI").unwrap();
        assert!(svg.starts_with("<svg"), "{svg}");
        assert!(svg.ends_with("</svg>"));
        assert!(!svg.contains("<?xml"));
    }
}
