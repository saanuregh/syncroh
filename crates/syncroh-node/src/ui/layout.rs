// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The page shell: sidebar, key bar, the palette, confirm and help dialogs, and the pages
//! outside the shell (signed out, refusals).

use std::fmt::Write as _;

use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

use super::auth::Flash;
use super::html::{Act, Control, esc, short_fingerprint, token_field};

/// What the sidebar and the shell show on every page.
pub(super) struct Shell {
    pub device: String,
    pub fingerprint: String,
    pub in_cluster: bool,
    /// The user paused syncing on this device.
    pub paused: bool,
    pub folders: usize,
    pub devices: usize,
    /// Proposals this device may still approve.
    pub proposals: usize,
    pub conflicts: usize,
    pub token: String,
    pub at_s: u64,
    pub flash: Option<Flash>,
    /// Palette "Go to" entries besides the pages: (label, href).
    pub go: Vec<(String, String)>,
    /// `Err(why)` when this device may not invite.
    pub invite: Result<(), String>,
}

/// One page's content.
pub(super) struct Page {
    /// The sidebar entry it belongs to: `overview`, `folders`, ...; `join` hides the others.
    pub nav: &'static str,
    pub title: String,
    /// Where the page is, for actions that come back to it.
    pub path: String,
    /// Keys of the page itself, for the key bar: `r Send deletes…|w Share with…`.
    pub keys: String,
    pub up: Option<String>,
    pub main: String,
}

const NAV: [(&str, &str, &str, char); 7] = [
    ("overview", "Overview", "/", 'o'),
    ("folders", "Folders", "/folders", 'f'),
    ("devices", "Devices", "/devices", 'd'),
    ("proposals", "Proposals", "/proposals", 'p'),
    ("conflicts", "Conflicts", "/conflicts", 'c'),
    ("trash", "Trash", "/trash", 't'),
    ("cluster", "Cluster spec", "/cluster", 's'),
];

/// The whole document for `page`.
pub(super) fn layout(shell: &Shell, page: &Page) -> Response {
    let mut out = String::with_capacity(16 * 1024);
    let _ = write!(
        out,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" \
         content=\"width=device-width, initial-scale=1\"><title>{} · syncroh</title>\
         <link rel=\"stylesheet\" href=\"/assets/app.css\"><script src=\"/assets/app.js\" defer>\
         </script></head><body><div class=\"app\" data-page=\"{}\" data-at=\"{}\">",
        esc(&page.title),
        if shell.in_cluster { page.nav } else { "join" },
        shell.at_s
    );
    sidebar(&mut out, shell, page.nav);
    let _ = write!(
        out,
        "<main data-keys=\"{}\" data-glob=\"{}\"",
        esc(&page.keys),
        if shell.in_cluster {
            "j/k Move|s Sync now|/ Commands|? Keys"
        } else {
            "? Keys"
        }
    );
    if let Some(up) = &page.up {
        let _ = write!(out, " data-up=\"{}\"", esc(up));
    }
    out.push_str(
        "><div class=\"callout warn banner\" role=\"alert\" hidden><div class=\"msg\"><b><i \
         aria-hidden=\"true\">↻</i>Lost the connection to the daemon.</b> <span \
         data-lost></span></div><button type=\"button\" class=\"btn\" data-retry>Try now</button>\
         </div>",
    );
    if let Some(flash) = &shell.flash {
        let _ = write!(
            out,
            "<div class=\"callout {} flash\" role=\"status\"><div class=\"msg\"><b><i \
             aria-hidden=\"true\">{}</i></b>{}</div></div>",
            if flash.ok { "ok" } else { "bad" },
            if flash.ok { "✓" } else { "✕" },
            esc(&flash.text)
        );
    }
    out.push_str(&page.main);
    out.push_str("</main><footer class=\"keys\" aria-label=\"Keys for the selected row\"><div class=\"ctx\"></div><div class=\"glob lo\"></div></footer>");
    globals(&mut out, shell, page);
    out.push_str("</div></body></html>");
    Html(out).into_response()
}

fn sidebar(out: &mut String, shell: &Shell, current: &str) {
    let _ = write!(
        out,
        "<nav class=\"side\" aria-label=\"Pages\"><div class=\"brand\">syncroh <span>· {}</span></div>\
         <div class=\"links\" data-block=\"links\">",
        esc(&shell.device)
    );
    for (nav, name, href, key) in NAV {
        let (extra, tip) = match nav {
            "folders" => (
                format!("<span class=\"count lo\">{}</span>", shell.folders),
                None,
            ),
            "devices" => (
                format!("<span class=\"count lo\">{}</span>", shell.devices),
                None,
            ),
            "proposals" if shell.proposals > 0 => (
                format!("<span class=\"badge\">{}</span>", shell.proposals),
                Some(if shell.proposals == 1 {
                    "1 proposal waits for your approval".to_owned()
                } else {
                    format!("{} proposals wait for your approval", shell.proposals)
                }),
            ),
            "conflicts" if shell.conflicts > 0 => (
                format!("<span class=\"badge\">{}</span>", shell.conflicts),
                Some(if shell.conflicts == 1 {
                    "1 conflict copy to look at".to_owned()
                } else {
                    format!("{} conflict copies to look at", shell.conflicts)
                }),
            ),
            _ => ("<span></span>".to_owned(), None),
        };
        let _ = write!(out, "<a href=\"{href}\"");
        if nav == current {
            out.push_str(" aria-current=\"page\"");
        }
        if let Some(tip) = tip {
            let _ = write!(out, " data-tip=\"{}\"", esc(&tip));
        }
        let _ = write!(out, ">{name}{extra}<kbd>g {key}</kbd></a>");
    }
    out.push_str("</div>");
    if !shell.in_cluster {
        let _ = write!(
            out,
            "<div class=\"joinside\"><span class=\"st wait\"><i aria-hidden=\"true\">…</i>not in a \
             cluster</span><p class=\"lo\">This device<br><span class=\"mono\">sha384:{}</span></p>\
             <p class=\"lo\">Folders, devices and the other pages appear after you join.</p></div>",
            esc(&short_fingerprint(&shell.fingerprint))
        );
    }
    out.push_str(
        "<div class=\"foot\"><span class=\"st ok\" data-live data-tip=\"Connected to the daemon. \
         Pages refresh by themselves when something changes.\"><i aria-hidden=\"true\">●</i>live\
         </span><span class=\"dim lo\" data-updated>updated now</span></div></nav>",
    );
}

/// Pauses or continues syncing on this device, through the form every page carries.
pub(super) fn pause_control(paused: bool) -> Control {
    let (text, label) = if paused {
        ("Continue syncing", "Continue syncing on this device")
    } else {
        ("Pause syncing", "Pause syncing on this device")
    };
    Control::new(text, 'u', label, Act::Submit("pause-form".to_owned()))
}

/// The forms, controls and dialogs every page shares.
fn globals(out: &mut String, shell: &Shell, page: &Page) {
    if shell.in_cluster {
        let _ = write!(
            out,
            "<form id=\"sync-form\" method=\"post\" action=\"/sync\" hidden>{}<input \
             type=\"hidden\" name=\"back\" value=\"{}\"></form>",
            token_field(&shell.token),
            esc(&page.path)
        );
        let sync = Control::new(
            "Sync now",
            's',
            "Sync now: scan every folder and pull from every connected device",
            Act::Submit("sync-form".to_owned()),
        )
        .hidden();
        let _ = write!(
            out,
            "<form id=\"pause-form\" method=\"post\" action=\"/{}\" hidden>{}<input \
             type=\"hidden\" name=\"back\" value=\"{}\"></form>",
            if shell.paused { "unpause" } else { "pause" },
            token_field(&shell.token),
            esc(&page.path)
        );
        let pause = pause_control(shell.paused).hidden();
        let invite = Control::new(
            "Invite a device",
            'i',
            "Invite a device…",
            match &shell.invite {
                Ok(()) => Act::Link("/invite".to_owned()),
                Err(why) => Act::Disabled(why.clone()),
            },
        )
        .hidden();
        let _ = write!(
            out,
            "<div class=\"global\" data-block=\"global\">{sync}{pause}{invite}</div>"
        );
    } else {
        out.push_str("<div class=\"global\" data-block=\"global\"></div>");
    }
    out.push_str("<template id=\"palette-go\" data-block=\"palette-go\">");
    if shell.in_cluster {
        for (_, name, href, key) in NAV {
            let _ = write!(
                out,
                "<a class=\"pi\" href=\"{href}\"><span>{name}</span><kbd>g {key}</kbd></a>"
            );
        }
        for (label, href) in &shell.go {
            let _ = write!(
                out,
                "<a class=\"pi\" href=\"{}\"><span>{}</span></a>",
                esc(href),
                esc(label)
            );
        }
    } else {
        out.push_str("<a class=\"pi\" href=\"/join\"><span>Join a cluster</span></a>");
    }
    out.push_str("</template>");
    out.push_str(
        "<dialog id=\"palette\" class=\"dlg pal\" aria-label=\"Command palette\"><input \
         type=\"text\" autocomplete=\"off\" spellcheck=\"false\" aria-label=\"Search or run a \
         command\" placeholder=\"Search or run a command\"><div class=\"list\" role=\"listbox\">\
         </div><footer><span class=\"sp\"><span class=\"k\"><kbd>↑</kbd><kbd>↓</kbd> move</span> \
         <span class=\"k\"><kbd>↵</kbd> run</span> <span class=\"k\"><kbd>Esc</kbd> close</span>\
         </span><span class=\"dim small\" data-results></span></footer></dialog>\
         <dialog id=\"confirm\" class=\"dlg\" role=\"alertdialog\" aria-labelledby=\"dlg-h\"></dialog>",
    );
    out.push_str(HELP);
    out.push_str("<div class=\"toasts\" role=\"status\" aria-live=\"polite\"></div>");
}

const HELP: &str = "<dialog id=\"help\" class=\"dlg wide\" aria-labelledby=\"help-h\"><header><h3 \
    id=\"help-h\">Keys</h3></header><div class=\"body sheet1\">\
    <div class=\"srow\"><span><kbd>g</kbd> then <kbd>o f d p c t s</kbd></span><span>Go to \
    Overview, Folders, Devices, Proposals, Conflicts, Trash, cluster Spec.</span></div>\
    <div class=\"srow\"><span><kbd>j</kbd> <kbd>k</kbd> or <kbd>↓</kbd> <kbd>↑</kbd> · <kbd>↵</kbd> \
    · <kbd>Esc</kbd></span><span>Move the selection, open it, close a dialog or go up one level.\
    </span></div><div class=\"srow\"><span><kbd>/</kbd> or <kbd>Ctrl K</kbd> · <kbd>?</kbd></span>\
    <span>Command palette, this list.</span></div><div class=\"srow\"><span><kbd>s</kbd> · \
    <kbd>i</kbd></span><span>Sync now, invite a device. They run from any page.</span></div>\
    <div class=\"srow\"><span><kbd>r</kbd> <kbd>x</kbd> <kbd>o</kbd> <kbd>d</kbd></span><span>On \
    the selected row: send held deletes, bring files back, override, remove device. Each opens a \
    confirm dialog.</span></div><div class=\"srow\"><span><kbd>w</kbd> <kbd>a</kbd> <kbd>u</kbd>\
    </span><span>On the selected row: share with, approve, restore from trash.</span></div></div>\
    <footer><span class=\"sp\"></span><button type=\"button\" class=\"btn\" data-close \
    autofocus>Close <kbd>Esc</kbd></button></footer></dialog>";

/// A page outside the shell, for refusals: no session, wrong host, a bad form.
pub(super) fn bare_page(text: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" \
         content=\"width=device-width, initial-scale=1\"><title>syncroh</title><link \
         rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><div class=\"bare\"><div \
         class=\"brand\">syncroh</div><div class=\"callout bad\"><div class=\"msg\">{}</div></div>\
         </div></body></html>",
        esc(text)
    ))
}

/// The answer to a request without a session: a 401 page telling the user how to sign in.
pub(super) fn signed_out() -> (StatusCode, Html<String>) {
    (
        StatusCode::UNAUTHORIZED,
        Html(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta \
             name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Signed out · \
             syncroh</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><div \
             class=\"bare\" data-signed-out><div class=\"brand\">syncroh</div><div class=\"callout \
             bad\"><div class=\"msg\"><b><i aria-hidden=\"true\">✕</i>Signed out.</b> The login \
             link was used or expired, or the daemon restarted. Run <code>syncroh ui</code> in a \
             terminal to get a new login link.</div></div></div></body></html>"
                .to_owned(),
        ),
    )
}
