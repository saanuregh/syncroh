// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HTML for the web UI: [`esc`], the one escaping helper every piece of dynamic text goes
//! through, and the small parts the pages share (states, action controls, confirm dialogs).
//! No template engine; no inline script or style, so the Content-Security-Policy stays
//! strict. The page shell is in `layout.rs`.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use super::auth::FORM_TOKEN_FIELD;

/// Text made safe for HTML content and quoted attribute values.
pub(super) struct Esc<'a>(&'a str);

/// Escapes `&`, `<`, `>`, `"` and `'`.
pub(super) fn esc(text: &str) -> Esc<'_> {
    Esc(text)
}

impl fmt::Display for Esc<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = self.0;
        while let Some(at) = rest.find(['&', '<', '>', '"', '\'']) {
            f.write_str(&rest[..at])?;
            f.write_str(match rest.as_bytes()[at] {
                b'&' => "&amp;",
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'"' => "&quot;",
                _ => "&#39;",
            })?;
            rest = &rest[at + 1..];
        }
        f.write_str(rest)
    }
}

/// `text` percent-encoded for one URL path segment or query value.
pub(super) fn url_part(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// A state shown as a glyph and a word; only exceptions (`warn`, `bad`, `wait`) are pills.
pub(super) struct StateLabel {
    pub class: &'static str,
    pub glyph: &'static str,
    pub word: String,
    pub tip: Option<String>,
}

impl StateLabel {
    pub(super) fn new(
        class: &'static str,
        glyph: &'static str,
        word: impl Into<String>,
    ) -> StateLabel {
        StateLabel {
            class,
            glyph,
            word: word.into(),
            tip: None,
        }
    }

    pub(super) fn tip(mut self, tip: impl Into<String>) -> StateLabel {
        self.tip = Some(tip.into());
        self
    }

    /// Focusable, so its tooltip shows on keyboard focus too (the header status).
    pub(super) fn focusable(&self) -> String {
        self.render(true)
    }

    fn render(&self, focusable: bool) -> String {
        let mut out = format!("<span class=\"st {}\"", self.class);
        if let Some(tip) = &self.tip {
            let _ = write!(out, " data-tip=\"{}\"", esc(tip));
            if focusable {
                out.push_str(" tabindex=\"0\"");
            }
        }
        let _ = write!(
            out,
            "><i aria-hidden=\"true\">{}</i>{}</span>",
            self.glyph,
            esc(&self.word)
        );
        out
    }
}

impl fmt::Display for StateLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(false))
    }
}

/// What an action control does when clicked or when its key is pressed.
pub(super) enum Act {
    /// Opens the confirm dialog from the `<template>` with this id.
    Confirm(String),
    /// Submits the form with this id.
    Submit(String),
    Link(String),
    /// Stays in place, dashed, and says why on hover, focus or key press.
    Disabled(String),
}

/// One action control. `key` is its shortcut; `label` names it in the command palette. A
/// hidden control has no button of its own on the page but still answers its key and the
/// palette, for actions of a row that shows only its main button.
pub(super) struct Control {
    pub text: String,
    pub key: Option<char>,
    pub label: String,
    pub act: Act,
    pub class: &'static str,
    pub hidden: bool,
    /// A tooltip for an enabled control; a disabled one shows its reason instead.
    pub tip: Option<String>,
}

impl Control {
    pub(super) fn new(
        text: impl Into<String>,
        key: char,
        label: impl Into<String>,
        act: Act,
    ) -> Control {
        Control {
            text: text.into(),
            key: Some(key),
            label: label.into(),
            act,
            class: "",
            hidden: false,
            tip: None,
        }
    }

    pub(super) fn tip(mut self, tip: impl Into<String>) -> Control {
        self.tip = Some(tip.into());
        self
    }

    pub(super) fn class(mut self, class: &'static str) -> Control {
        self.class = class;
        self
    }

    pub(super) fn hidden(mut self) -> Control {
        self.hidden = true;
        self
    }

    pub(super) fn enabled(&self) -> bool {
        !matches!(self.act, Act::Disabled(_))
    }

    /// `k Text` for the key bar.
    pub(super) fn key_hint(&self) -> Option<String> {
        Some(format!("{} {}", self.key?, self.text))
    }
}

impl fmt::Display for Control {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = if self.class.is_empty() {
            "btn".to_owned()
        } else {
            format!("btn {}", self.class)
        };
        let mut attrs = String::new();
        if let Some(key) = self.key {
            let _ = write!(attrs, " data-key=\"{key}\"");
        }
        let _ = write!(attrs, " data-label=\"{}\"", esc(&self.label));
        if self.hidden {
            attrs.push_str(" hidden");
        }
        if let (Some(tip), true) = (&self.tip, self.enabled()) {
            let _ = write!(attrs, " data-tip=\"{}\"", esc(tip));
        }
        let kbd = match (self.key, self.hidden) {
            (Some(key), false) => format!(" <kbd>{key}</kbd>"),
            _ => String::new(),
        };
        match &self.act {
            Act::Link(href) => write!(
                f,
                "<a class=\"{class}\" href=\"{}\"{attrs}>{}{kbd}</a>",
                esc(href),
                esc(&self.text)
            ),
            Act::Confirm(template) => write!(
                f,
                "<button type=\"button\" class=\"{class}\" data-confirm=\"{}\"{attrs}>{}{kbd}</button>",
                esc(template),
                esc(&self.text)
            ),
            Act::Submit(form) => write!(
                f,
                "<button type=\"submit\" form=\"{}\" class=\"{class}\"{attrs}>{}{kbd}</button>",
                esc(form),
                esc(&self.text)
            ),
            Act::Disabled(why) => write!(
                f,
                "<button type=\"button\" class=\"{class}\" aria-disabled=\"true\" data-tip=\"{}\"{attrs}>{}{kbd}</button>",
                esc(why),
                esc(&self.text)
            ),
        }
    }
}

/// `<template>`s for the confirm dialogs of one page, by id, each rendered once.
#[derive(Default)]
pub(super) struct Templates(BTreeMap<String, String>);

impl Templates {
    pub(super) fn add(&mut self, id: &str, render: impl FnOnce() -> String) {
        if !self.0.contains_key(id) {
            let html = render();
            self.0.insert(id.to_owned(), html);
        }
    }

    pub(super) fn html(&self) -> String {
        self.0
            .iter()
            .map(|(id, html)| format!("<template id=\"{}\">{html}</template>", esc(id)))
            .collect()
    }
}

/// The hidden form-token field every form carries.
pub(super) fn token_field(token: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{FORM_TOKEN_FIELD}\" value=\"{}\">",
        esc(token)
    )
}

/// One confirm dialog's content: the question, fact rows, sample paths and a form whose
/// button repeats the verb. Cancel has focus, so Enter alone never confirms.
pub(super) struct Confirm<'a> {
    pub title: String,
    pub note: Option<String>,
    pub facts: Vec<(&'a str, String)>,
    pub paths: &'a [String],
    pub more: usize,
    pub action: String,
    pub fields: Vec<(&'a str, String)>,
    pub verb: String,
    pub danger: bool,
    pub token: &'a str,
}

impl fmt::Display for Confirm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<header><h3 id=\"dlg-h\">{}</h3>", esc(&self.title))?;
        if let Some(note) = &self.note {
            write!(f, "<span class=\"dim\">{}</span>", esc(note))?;
        }
        f.write_str("</header><div class=\"body\"><dl class=\"facts\">")?;
        for (term, text) in &self.facts {
            write!(f, "<dt>{}</dt><dd>{}</dd>", esc(term), esc(text))?;
        }
        f.write_str("</dl>")?;
        if !self.paths.is_empty() {
            f.write_str(&paths_list(self.paths, self.more))?;
        }
        write!(
            f,
            "</div><form method=\"post\" action=\"{}\">{}",
            esc(&self.action),
            token_field(self.token)
        )?;
        for (name, value) in &self.fields {
            write!(
                f,
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                esc(name),
                esc(value)
            )?;
        }
        write!(
            f,
            "<footer><span class=\"sp\"></span><button type=\"button\" class=\"btn\" data-close \
             autofocus>Cancel <kbd>Esc</kbd></button><button type=\"submit\" class=\"btn {}\">{}</button>\
             </footer></form>",
            if self.danger { "danger" } else { "pri" },
            esc(&self.verb)
        )
    }
}

/// A list of paths, with "and N more" when `more` is above zero.
pub(super) fn paths_list(paths: &[String], more: usize) -> String {
    let mut out = String::from("<ul class=\"paths mono\">");
    for path in paths {
        let _ = write!(out, "<li>{}</li>", esc(path));
    }
    if more > 0 {
        let _ = write!(out, "<li class=\"more\">and {more} more</li>");
    }
    out.push_str("</ul>");
    out
}

/// A fingerprint as groups of four hex digits, for comparing by eye.
pub(super) fn fingerprint_groups(fingerprint: &str, class: &str) -> String {
    let hex = fingerprint.strip_prefix("sha384:").unwrap_or(fingerprint);
    let mut out = format!(
        "<div class=\"fp {class}\" aria-label=\"Fingerprint {}\">",
        esc(fingerprint)
    );
    let chars: Vec<char> = hex.chars().collect();
    for group in chars.chunks(4) {
        let group: String = group.iter().collect();
        let _ = write!(out, "<span>{}</span>", esc(&group));
    }
    out.push_str("</div>");
    out
}

/// `sha384:1f0a…9b3c`-style short form: the first and last four hex digits.
pub(super) fn short_fingerprint(fingerprint: &str) -> String {
    let hex = fingerprint.strip_prefix("sha384:").unwrap_or(fingerprint);
    if hex.len() <= 8 {
        return hex.to_owned();
    }
    format!("{}…{}", &hex[..4], &hex[hex.len() - 4..])
}

/// A duration in its largest whole unit: `12 s`, `4 min`, `3 h`, `3 d`.
pub(super) fn span(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        3600..86_400 => format!("{} h", seconds / 3600),
        _ => format!("{} d", seconds / 86_400),
    }
}

/// `n thing` or `n things`.
pub(super) fn count(n: usize, thing: &str) -> String {
    if n == 1 {
        format!("1 {thing}")
    } else {
        format!("{n} {thing}s")
    }
}

/// A byte count in B, kB, MB or GB.
pub(super) fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "kB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_and_quotes() {
        assert_eq!(
            esc("<script>x</script> a\"b & 'c'").to_string(),
            "&lt;script&gt;x&lt;/script&gt; a&quot;b &amp; &#39;c&#39;"
        );
        assert_eq!(esc("plain").to_string(), "plain");
        assert_eq!(esc("").to_string(), "");
    }

    #[test]
    fn url_parts_keep_only_unreserved_bytes() {
        assert_eq!(url_part("photos-1.x_~"), "photos-1.x_~");
        assert_eq!(url_part("a b/c?d\"é"), "a%20b%2Fc%3Fd%22%C3%A9");
    }

    #[test]
    fn spans_use_their_largest_unit() {
        assert_eq!(span(12), "12 s");
        assert_eq!(span(240), "4 min");
        assert_eq!(span(3 * 3600 + 5), "3 h");
        assert_eq!(span(3 * 86_400), "3 d");
        assert_eq!(size(999), "999 B");
        assert_eq!(size(2_100_000), "2.1 MB");
    }
}
