// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The action controls and the dialogs behind them: a folder's held deletes, override and
//! share, approving a proposal, and removing a device. Each dangerous action is named by its
//! outcome, and its confirm button repeats the verb ("Propose …" when the change needs more
//! than one approval).

use std::fmt::Write as _;

use super::html::{
    Act, Confirm, Control, count, esc, short_fingerprint, span, token_field, url_part,
};
use super::rows::{Cx, device_folders, names_or};
use super::states;
use crate::api::overview::{self, Held};
use crate::api::{DeviceRow, FolderRow, ProposalRow};
use crate::spec_text::{SpecChange, proposal_change_list};

/// The folder's actions, in key order: send or apply held deletes (`r`), bring the files back
/// or keep them (`x`), override (`o`) and share (`w`).
pub(super) fn folder_controls(context: &mut Cx<'_>, folder: &FolderRow) -> Vec<Control> {
    let mut controls = Vec::new();
    let id = &folder.id;
    let n = folder.held_deletes.count;
    let sample = &folder.held_deletes.sample;
    let more = n.saturating_sub(sample.len());
    let path = folder.path.display().to_string();
    let token = context.token;
    if let Some(held) = overview::held(folder) {
        let shared = names_or(&folder.shared_with, "no other device");
        let (resume_text, resume_title, resume_verb, resume_facts) = match held {
            Held::Local => (
                format!("Send {n} deletes…"),
                format!("Send {} from {id}?", count(n, "delete")),
                format!("Send {}", count(n, "delete")),
                vec![
                    (
                        "What happens",
                        format!("The same {} are deleted on {shared}.", count(n, "file")),
                    ),
                    (
                        "What is kept",
                        "Each device moves them to its trash first.".to_owned(),
                    ),
                    ("Undo", "Restore them from Trash on each device.".to_owned()),
                ],
            ),
            Held::Incoming => (
                format!("Apply {n} deletes…"),
                format!("Apply {} to {id}?", count(n, "delete")),
                format!("Apply {}", count(n, "delete")),
                vec![
                    (
                        "What happens",
                        format!(
                            "The {} other devices deleted are deleted here too.",
                            count(n, "file")
                        ),
                    ),
                    (
                        "What is kept",
                        "This device moves them to its trash first.".to_owned(),
                    ),
                    ("Undo", "Restore them from Trash on this device.".to_owned()),
                ],
            ),
        };
        let (reject_text, reject_title, reject_verb, reject_facts) = match held {
            Held::Local => (
                format!("Bring {n} files back…"),
                format!("Bring {} back to {id}?", count(n, "file")),
                format!("Bring {} back", count(n, "file")),
                vec![
                    (
                        "What happens",
                        format!("The {} come back in {path}.", count(n, "deleted file")),
                    ),
                    (
                        "Other devices",
                        "Nothing changes. The deletes were never sent.".to_owned(),
                    ),
                    ("Undo", "Delete the files again.".to_owned()),
                ],
            ),
            Held::Incoming => (
                format!("Keep {n} files…"),
                format!("Keep {} in {id}?", count(n, "file")),
                format!("Keep {}", count(n, "file")),
                vec![
                    (
                        "What happens",
                        "The files stay here and are sent back to the devices that deleted them."
                            .to_owned(),
                    ),
                    ("Undo", "Delete the files again.".to_owned()),
                ],
            ),
        };
        let resume_id = format!("t-resume-{id}");
        context.templates.add(&resume_id, || {
            Confirm {
                title: resume_title,
                note: None,
                facts: resume_facts,
                paths: sample,
                more,
                action: format!("/folders/{}/resume", url_part(id)),
                fields: Vec::new(),
                verb: resume_verb,
                danger: true,
                token,
            }
            .to_string()
        });
        let reject_id = format!("t-reject-{id}");
        context.templates.add(&reject_id, || {
            Confirm {
                title: reject_title,
                note: None,
                facts: reject_facts,
                paths: sample,
                more,
                action: format!("/folders/{}/reject", url_part(id)),
                fields: Vec::new(),
                verb: reject_verb,
                danger: false,
                token,
            }
            .to_string()
        });
        let label = |text: &str| format!("{id}: {}", text.to_lowercase());
        controls.push(
            Control::new(
                &resume_text,
                'r',
                label(&resume_text),
                Act::Confirm(resume_id),
            )
            .class("dng")
            .tip(format!("syncroh folder resume {id}")),
        );
        controls.push(
            Control::new(
                &reject_text,
                'x',
                label(&reject_text),
                Act::Confirm(reject_id),
            )
            .tip(format!("syncroh folder reject {id}")),
        );
    }
    controls.push(override_control(context, folder));
    controls.push(share_control(context, folder));
    controls
}

fn override_control(context: &mut Cx<'_>, folder: &FolderRow) -> Control {
    let id = &folder.id;
    let n = folder.out_of_sync.count;
    let label = format!("{id}: override…");
    if n == 0 {
        let me = context.snapshot.me().map(|me| me.name.as_str());
        let send_only = context.snapshot.spec.as_ref().is_some_and(|spec| {
            spec.folders.iter().any(|entry| {
                entry.id == *id && me.is_some_and(|me| entry.send_only.iter().any(|d| d == me))
            })
        });
        let why = if send_only {
            format!("Nothing in {id} is out of sync, so there is nothing to override.")
        } else {
            format!("{id} is not send-only on this device, so there is nothing to override.")
        };
        return Control::new("Override…", 'o', label, Act::Disabled(why)).class("tl");
    }
    let template = format!("t-override-{id}");
    let others = names_or(&folder.shared_with, "the other devices");
    let token = context.token;
    context.templates.add(&template, || {
        Confirm {
            title: format!("Override {} in {id}?", count(n, "path")),
            note: None,
            facts: vec![
                (
                    "What happens",
                    format!(
                        "This device's version of these paths replaces the one on {others}; files \
                         this device does not have are deleted there, under the delete guard."
                    ),
                ),
                (
                    "What is kept",
                    "They move replaced versions to their trash.".to_owned(),
                ),
                (
                    "Undo",
                    "Restore them from Trash on those devices.".to_owned(),
                ),
            ],
            paths: &folder.out_of_sync.sample,
            more: n.saturating_sub(folder.out_of_sync.sample.len()),
            action: format!("/folders/{}/override", url_part(id)),
            fields: Vec::new(),
            verb: format!("Override {}", count(n, "path")),
            danger: true,
            token,
        }
        .to_string()
    });
    Control::new(
        format!("Override {n} paths…"),
        'o',
        label,
        Act::Confirm(template),
    )
    .class("dng tl")
    .tip(format!("syncroh folder override {id}"))
}

fn share_control(context: &mut Cx<'_>, folder: &FolderRow) -> Control {
    let id = &folder.id;
    let label = format!("{id}: share with…");
    if let Err(why) = context.snapshot.admin_only("share a folder") {
        return Control::new("Share with…", 'w', label, Act::Disabled(why));
    }
    let candidates: Vec<&DeviceRow> = context
        .snapshot
        .devices
        .iter()
        .filter(|device| !device.this_device && !folder.shared_with.contains(&device.name))
        .collect();
    if candidates.is_empty() {
        return Control::new(
            "Share with…",
            'w',
            label,
            Act::Disabled(format!("Every device in the cluster already shares {id}.")),
        );
    }
    let template = format!("t-share-{id}");
    let approvals = context.snapshot.approvals();
    let others = context.snapshot.other_admins();
    let now_s = context.snapshot.now_s;
    let token = context.token;
    context.templates.add(&template, || {
        let mut out = format!(
            "<form method=\"post\" action=\"/folders/{}/share\">{}<header><h3 id=\"dlg-h\">Share \
             {} with…</h3></header><div class=\"body\"><fieldset class=\"checks\"><legend>Devices\
             </legend>",
            url_part(id),
            token_field(token),
            esc(id)
        );
        for (index, device) in candidates.iter().enumerate() {
            let _ = write!(
                out,
                "<label><input type=\"checkbox\" name=\"device\" value=\"{}\"{}> {} {}</label>",
                esc(&device.name),
                if index == 0 { " autofocus" } else { "" },
                esc(&device.name),
                states::device(device, now_s)
            );
        }
        let _ = write!(
            out,
            "</fieldset><dl class=\"facts\"><dt>What happens</dt><dd>Each device you pick starts \
             syncing {}.</dd>",
            esc(id)
        );
        if approvals > 1 {
            let _ = write!(
                out,
                "<dt>Needs</dt><dd>{approvals} approvals. Yours is the first; {} must also \
                 approve.</dd>",
                esc(&others)
            );
        }
        let _ = write!(
            out,
            "</dl></div><footer><span class=\"sp\"></span><button type=\"button\" class=\"btn\" \
             data-close>Cancel <kbd>Esc</kbd></button><button type=\"submit\" class=\"btn pri\">\
             {}</button></footer></form>",
            if approvals > 1 {
                "Propose sharing"
            } else {
                "Share"
            }
        );
        out
    });
    Control::new("Share with…", 'w', label, Act::Confirm(template))
}

/// Approving a proposal (`a`), after a dialog that shows the whole change.
pub(super) fn approve_control(context: &mut Cx<'_>, row: &ProposalRow) -> Control {
    let id = row.id.to_string();
    let short = short_fingerprint(&id);
    let summary = context.snapshot.proposal_summary(row);
    let label = format!("Approve {}'s proposal: {summary} ({short})…", row.proposer);
    let me = context.snapshot.me().map(|me| me.name.clone());
    if let Err(why) = context.snapshot.admin_only("approve") {
        return Control::new("Approve…", 'a', label, Act::Disabled(why));
    }
    let missing = row.required.saturating_sub(row.approvals);
    if me.is_some_and(|me| row.signers.contains(&me)) {
        return Control::new(
            "Approve…",
            'a',
            label,
            Act::Disabled(format!(
                "You approved this already; it waits for {} more.",
                missing
            )),
        );
    }
    let template = format!("t-approve-{id}");
    let changes: Vec<String> = context
        .snapshot
        .spec
        .as_ref()
        .map(|head| {
            proposal_change_list(head, &row.body)
                .iter()
                .map(SpecChange::sentence)
                .collect()
        })
        .unwrap_or_default();
    let token = context.token;
    let left = row.expires_s.saturating_sub(context.snapshot.now_s);
    context.templates.add(&template, || {
        Confirm {
            title: format!("Approve {}'s change?", row.proposer),
            note: None,
            facts: vec![
                ("Signed by", row.signers.join(", ")),
                (
                    "What happens",
                    if missing <= 1 {
                        "The change applies as soon as you approve.".to_owned()
                    } else {
                        format!(
                            "It still needs {} after yours.",
                            count(missing - 1, "approval")
                        )
                    },
                ),
                ("Expires", format!("in {}", span(left))),
                (
                    "Changes",
                    format!("{}, listed below", count(changes.len(), "change")),
                ),
            ],
            paths: &changes,
            more: 0,
            action: "/proposals/approve".to_owned(),
            fields: vec![("id", id.clone())],
            verb: "Approve".to_owned(),
            danger: false,
            token,
        }
        .to_string()
    });
    Control::new("Approve…", 'a', label, Act::Confirm(template))
}

/// Removing a device from the cluster (`d`); none for this device.
pub(super) fn remove_control(context: &mut Cx<'_>, device: &DeviceRow) -> Option<Control> {
    if device.this_device {
        return None;
    }
    let name = &device.name;
    let label = format!("{name}: remove from the cluster…");
    if let Err(why) = context.snapshot.admin_only("remove a device") {
        return Some(Control::new("Remove…", 'd', label, Act::Disabled(why)).class("tl"));
    }
    let template = format!("t-remove-{name}");
    let folders = device_folders(context.snapshot, device);
    let approvals = context.snapshot.approvals();
    let others = context.snapshot.other_admins();
    let token = context.token;
    context.templates.add(&template, || {
        let mut happens = format!("{name} can no longer connect, and its changes are refused.");
        if !folders.is_empty() {
            let _ = write!(happens, " It stops sharing {}.", names_or(&folders, ""));
        }
        let mut facts = vec![
            ("What happens", happens),
            (
                "What is kept",
                format!("The files already on {name} stay on it."),
            ),
        ];
        if approvals > 1 {
            facts.push((
                "Needs",
                format!("{approvals} approvals. Yours is the first; {others} must also approve."),
            ));
        }
        facts.push(("Undo", format!("Invite {name} again.")));
        Confirm {
            title: format!("Remove {name} from the cluster?"),
            note: None,
            facts,
            paths: &[],
            more: 0,
            action: "/devices/remove".to_owned(),
            fields: vec![("name", name.clone())],
            verb: if approvals > 1 {
                format!("Propose removing {name}")
            } else {
                format!("Remove {name}")
            },
            danger: true,
            token,
        }
        .to_string()
    });
    Some(Control::new("Remove…", 'd', label, Act::Confirm(template)).class("dng tl"))
}
