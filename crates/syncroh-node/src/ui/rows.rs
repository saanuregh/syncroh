// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rows several pages share: folders, devices, members, trash and "Needs you"; their actions
//! come from `controls.rs`.

use std::fmt::Write as _;

use super::controls::{folder_controls, remove_control};
use super::html::{
    Act, Control, Templates, count, esc, short_fingerprint, size, span, token_field, url_part,
};
use super::pages::Snapshot;
use super::states;
use crate::api::{DeviceRow, FolderRow, TrashRow};

/// What a page's rows need: the snapshot, the form token and the dialogs they open.
pub(super) struct Cx<'a> {
    pub snapshot: &'a Snapshot,
    pub token: &'a str,
    pub templates: Templates,
}

impl<'a> Cx<'a> {
    pub(super) fn new(snapshot: &'a Snapshot, token: &'a str) -> Cx<'a> {
        Cx {
            snapshot,
            token,
            templates: Templates::default(),
        }
    }
}

/// `a`, `a and b`, `a, b and c`, or `fallback` for none.
pub(super) fn names_or(names: &[String], fallback: &str) -> String {
    match names {
        [] => fallback.to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// `↵ Open|r Send 3 deletes…` for a row's `data-keys`.
fn keys(first: &str, controls: &[Control]) -> String {
    let mut parts = vec![first.to_owned()];
    parts.extend(
        controls
            .iter()
            .filter(|control| control.enabled())
            .filter_map(Control::key_hint),
    );
    parts.join("|")
}

/// The row's actions without buttons of their own: their keys work on the selected row, and a
/// disabled one says why in a toast and in the palette.
fn hidden_controls(controls: Vec<Control>) -> String {
    controls
        .into_iter()
        .map(|control| control.hidden().to_string())
        .collect()
}

/// The folders this device shares with `device`: all of its own for itself.
pub(super) fn device_folders(snapshot: &Snapshot, device: &DeviceRow) -> Vec<String> {
    snapshot
        .status
        .folders
        .iter()
        .filter(|folder| device.this_device || folder.shared_with.contains(&device.name))
        .map(|folder| folder.id.clone())
        .collect()
}

/// A "Needs you" row: what waits, where to review it, and its actions on keys. `id` is unique
/// among the rows on the page so live refresh preserves selection.
pub(super) fn need_row(
    id: &str,
    name: &str,
    href: &str,
    text: &str,
    controls: Vec<Control>,
) -> String {
    let open = if href == "/conflicts" {
        "Open"
    } else {
        "Review"
    };
    format!(
        "<tr data-row tabindex=\"-1\" data-id=\"need-{}\" data-href=\"{}\" data-keys=\"{}\"><td \
         class=\"c-name\"><a class=\"name\" href=\"{}\">{}</a></td><td class=\"grow\">{}</td><td \
         class=\"r\"><a class=\"btn\" href=\"{}\" tabindex=\"-1\">{open}</a>{}</td></tr>",
        esc(id),
        esc(href),
        esc(&keys(&format!("↵ {open}"), &controls)),
        esc(href),
        esc(name),
        esc(text),
        esc(href),
        hidden_controls(controls)
    )
}

pub(super) fn folder_row(context: &mut Cx<'_>, folder: &FolderRow) -> String {
    let href = format!("/folders/{}", url_part(&folder.id));
    let controls = folder_controls(context, folder);
    let mut notes = Vec::new();
    if folder.conflicts > 0 {
        notes.push(count(folder.conflicts, "conflict"));
    }
    if folder.unsent.count > 0 {
        notes.push(format!("{} not sent", folder.unsent.count));
    }
    if folder.not_scanned > 0 {
        notes.push(format!("{} not scanned", folder.not_scanned));
    }
    format!(
        "<tr data-row tabindex=\"-1\" data-id=\"folder-{}\" data-href=\"{}\" data-keys=\"{}\"><td>\
         <a class=\"name\" href=\"{}\">{}</a></td><td>{}</td><td class=\"lo mono dim path\" data-tip=\"{}\">{}</td><td \
         class=\"grow dim\">{}</td><td class=\"dim\">{}{}</td></tr>",
        esc(&folder.id),
        esc(&href),
        esc(&keys("↵ Open", &controls)),
        esc(&href),
        esc(&folder.id),
        states::folder(folder),
        esc(&folder.path.display().to_string()),
        esc(&folder.path.display().to_string()),
        esc(&folder.shared_with.join(", ")),
        esc(&notes.join(" · ")),
        hidden_controls(controls)
    )
}

/// The devices table, with the invite button; on the devices page (`on_page`) each row shows
/// its remove button, on the overview only its key.
pub(super) fn devices_block(context: &mut Cx<'_>, title: &str, overview: bool) -> String {
    let snapshot = context.snapshot;
    let invite = Control::new(
        "Invite a device",
        'i',
        "Invite a device…",
        match snapshot.admin_only("invite") {
            Ok(()) => Act::Link("/invite".to_owned()),
            Err(why) => Act::Disabled(why),
        },
    )
    .class("tl")
    .tip("Make a 10-minute invite: link, 12 words and QR code (i)");
    let mut out = format!(
        "<div data-block=\"devices\"><div class=\"sec\"><h2>{}</h2><span class=\"n\">{}</span><div \
         class=\"acts\">{invite}</div></div>",
        esc(title),
        snapshot.devices.len()
    );
    if snapshot.devices.is_empty() {
        out.push_str("<div class=\"empty\">No devices yet: this device is not added to its cluster.</div></div>");
        return out;
    }
    out.push_str(
        "<table><thead><tr><th class=\"c-name\">Device</th><th class=\"c-state\">State</th><th>Role\
         </th><th>Folders</th><th class=\"lo\">Fingerprint</th><th></th></tr></thead><tbody>",
    );
    for device in &snapshot.devices {
        let remove = remove_control(context, device);
        let controls: Vec<Control> = remove.into_iter().collect();
        let row_keys = keys(if overview { "↵ Open" } else { "" }, &controls);
        let row_keys = row_keys.trim_start_matches('|');
        let href = if overview {
            format!(" data-href=\"/devices#device-{}\"", url_part(&device.name))
        } else {
            String::new()
        };
        let actions = if overview {
            hidden_controls(controls)
        } else {
            controls.iter().map(ToString::to_string).collect()
        };
        let _ = write!(
            out,
            "<tr data-row tabindex=\"-1\" id=\"device-{}\" data-id=\"device-{}\"{href} \
             data-keys=\"{}\"><td><span class=\"name\">{}</span></td><td>{}</td><td \
             class=\"dim\">{}</td><td class=\"grow dim\">{}</td><td class=\"lo mono dim\" \
             data-tip=\"{}\">{}</td><td class=\"r\">{actions}</td></tr>",
            esc(&device.name),
            esc(&device.name),
            esc(row_keys),
            esc(&device.name),
            states::device(device, snapshot.now_s),
            if device.admin { "admin" } else { "member" },
            esc(&device_folders(snapshot, device).join(", ")),
            esc(&device.fingerprint),
            esc(&short_fingerprint(&device.fingerprint)),
        );
    }
    out.push_str("</tbody></table></div>");
    out
}

/// The devices that share a folder, with when each last acknowledged it.
pub(super) fn members_block(context: &mut Cx<'_>, folder: &FolderRow) -> String {
    let snapshot = context.snapshot;
    let mut out = format!(
        "<div class=\"sec\" id=\"members\"><h2>Members</h2><span class=\"n\">{}</span></div>",
        folder.acks.len()
    );
    if folder.acks.is_empty() {
        out.push_str("<div class=\"empty\">No other device shares this folder.</div>");
        return out;
    }
    out.push_str("<table><tbody>");
    for member in &folder.acks {
        let state = snapshot
            .devices
            .iter()
            .find(|device| device.name == member.name)
            .map(|device| states::device(device, snapshot.now_s).to_string())
            .unwrap_or_default();
        let heard = match member.heard_s {
            Some(at) => format!(
                "acknowledged {} ago",
                span(snapshot.now_s.saturating_sub(at))
            ),
            None => "no acknowledgement yet".to_owned(),
        };
        let href = format!("/devices#device-{}", url_part(&member.name));
        let _ = write!(
            out,
            "<tr data-row tabindex=\"-1\" data-id=\"member-{}\" data-href=\"{}\" data-keys=\"↵ \
             Open device\"><td class=\"c-name\"><a class=\"name\" href=\"{}\">{}</a></td><td \
             class=\"c-state\">{state}</td><td class=\"grow dim\">{}</td></tr>",
            esc(&member.name),
            esc(&href),
            esc(&href),
            esc(&member.name),
            esc(&heard)
        );
    }
    out.push_str("</tbody></table>");
    out
}

/// Trash rows, each with its restore button (`u`).
pub(super) fn trash_table(context: &mut Cx<'_>, folder: &str, rows: &[TrashRow]) -> String {
    let now_s = context.snapshot.now_s;
    let mut out = String::from(
        "<table><thead><tr><th>Path</th><th>Why</th><th class=\"r lo\">Size</th><th \
         class=\"lo\">When</th><th></th></tr></thead><tbody>",
    );
    for row in rows {
        let _ = write!(
            out,
            "<tr data-row tabindex=\"-1\" data-id=\"trash-{}\" data-keys=\"u Restore\"><td \
             class=\"grow mono\">{}</td><td class=\"dim\">{}</td><td class=\"r dim lo\">{}</td><td \
             class=\"dim lo\">{} ago</td><td class=\"r\"><form method=\"post\" \
             action=\"/trash/{}/restore\" class=\"inline\">{}<input type=\"hidden\" name=\"id\" \
             value=\"{}\"><button type=\"submit\" class=\"btn\" data-key=\"u\" \
             data-label=\"{}\">Restore</button></form></td></tr>",
            esc(&row.id),
            esc(&row.path),
            esc(&row.reason),
            if row.kind == "file" {
                size(row.size)
            } else {
                esc(&row.kind).to_string()
            },
            span(now_s.saturating_sub(row.trashed_at_s)),
            url_part(folder),
            token_field(context.token),
            esc(&row.id),
            esc(&format!("{folder}: restore {}", row.path)),
        );
    }
    out.push_str("</tbody></table>");
    out
}
