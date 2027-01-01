// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Text forms shared by the library, the API, the CLI and the apps.

use std::path::Path;

/// Lowercase hex, as `cluster.toml` writes an EndpointId and file names hold content hashes.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An error and each of its sources, joined by ": ", for logs and API answers.
pub fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// `sha384:1f0a…9b3c`-style short form: the first and last four hex digits.
pub(crate) fn short_fingerprint(fingerprint: &str) -> String {
    let hex = fingerprint.strip_prefix("sha384:").unwrap_or(fingerprint);
    if hex.len() <= 8 {
        return hex.to_owned();
    }
    format!("{}…{}", &hex[..4], &hex[hex.len() - 4..])
}

/// `text` percent-encoded for one URL path segment or query value.
pub(crate) fn url_part(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A duration in its largest whole unit: `12 s`, `4 min`, `3 h`, `3 d`.
pub(crate) fn span(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        3600..86_400 => format!("{} h", seconds / 3600),
        _ => format!("{} d", seconds / 86_400),
    }
}

/// `n thing` or `n things`.
pub(crate) fn count(n: usize, thing: &str) -> String {
    if n == 1 {
        format!("1 {thing}")
    } else {
        format!("{n} {thing}s")
    }
}

/// `a`, `a and b`, `a, b and c`, or `fallback` for none.
pub(crate) fn names_or(names: &[String], fallback: &str) -> String {
    match names {
        [] => fallback.to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// `text` made safe for the content of an XML or HTML element; quotes stay as they are.
pub fn xml_escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// `path` as text a service or autostart file can hold; `None` when it is not UTF-8 or has
/// control characters.
pub fn path_text(path: &Path) -> Option<&str> {
    path.to_str()
        .filter(|text| !text.contains(char::is_control))
}

/// `text` with a capital first letter.
pub fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// `text` on one line of at most `max` characters.
pub fn one_line(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max {
        return line;
    }
    let mut short: String = line.chars().take(max - 1).collect();
    short.push('…');
    short
}
