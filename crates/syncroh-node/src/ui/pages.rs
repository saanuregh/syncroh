// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What every page loads ([`Snapshot`]), the shell around a page, and the overview and folder
//! pages.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use syncroh_core::spec::ClusterSpec;

use super::auth::SessionId;
use super::html::{count, esc, short_fingerprint, span, url_part};
use super::layout::{Page, Shell, layout};
use super::rows::{self, Cx};
use super::{AppState, node, states};
use crate::api::handlers::handle;
use crate::api::{ApiError, Command, DeviceRow, FolderRow, ProposalRow, Reply, StatusReply};
use crate::node::Node;
use crate::spec_text::{SpecChange, proposal_change_list};

/// Everything the shell and most pages show, read through the API handlers.
pub(super) struct Snapshot {
    pub status: StatusReply,
    /// Empty before enrollment.
    pub devices: Vec<DeviceRow>,
    pub proposals: Vec<ProposalRow>,
    /// The head's spec, once enrolled.
    pub spec: Option<ClusterSpec>,
    pub now_s: u64,
}

pub(super) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub(super) fn unexpected(reply: Reply) -> ApiError {
    ApiError::new(format!("the node sent an unexpected answer: {reply:?}"))
}

/// Asks the node, as the CLI would over the socket.
pub(super) async fn ask(node: &Arc<Node>, command: Command) -> Result<Reply, ApiError> {
    handle(node, command).await
}

impl Snapshot {
    pub(super) async fn load(node: &Arc<Node>) -> Result<Snapshot, ApiError> {
        let status = match ask(node, Command::Status).await? {
            Reply::Status(status) => status,
            other => return Err(unexpected(other)),
        };
        let (mut devices, mut proposals, mut spec) = (Vec::new(), Vec::new(), None);
        if status.enrolled {
            match ask(node, Command::DeviceList).await? {
                Reply::Devices(rows) => devices = rows,
                other => return Err(unexpected(other)),
            }
            match ask(node, Command::ProposalList).await? {
                Reply::Proposals(rows) => proposals = rows,
                other => return Err(unexpected(other)),
            }
            match ask(node, Command::ClusterExport { at: None }).await? {
                Reply::Spec(head) => spec = Some(head),
                other => return Err(unexpected(other)),
            }
        }
        Ok(Snapshot {
            status,
            devices,
            proposals,
            spec,
            now_s: now_s(),
        })
    }

    /// This device's row in the spec.
    pub(super) fn me(&self) -> Option<&DeviceRow> {
        self.devices.iter().find(|device| device.this_device)
    }

    pub(super) fn admin(&self) -> bool {
        self.me().is_some_and(|me| me.admin)
    }

    /// Approvals a spec change needs.
    pub(super) fn approvals(&self) -> usize {
        self.spec.as_ref().map_or(1, |spec| {
            usize::try_from(spec.approvals).unwrap_or(usize::MAX)
        })
    }

    /// The admins besides this device, as "a or b".
    pub(super) fn other_admins(&self) -> String {
        let names: Vec<&str> = self
            .devices
            .iter()
            .filter(|device| device.admin && !device.this_device)
            .map(|device| device.name.as_str())
            .collect();
        match names.as_slice() {
            [] => "another admin".to_owned(),
            [one] => (*one).to_owned(),
            [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
        }
    }

    /// Why this device may not change the spec, if it may not.
    pub(super) fn admin_only(&self, what: &str) -> Result<(), String> {
        if self.admin() {
            Ok(())
        } else {
            Err(format!(
                "Only an admin can {what}. Ask {}.",
                self.other_admins()
            ))
        }
    }

    pub(super) fn conflicts(&self) -> usize {
        self.status
            .folders
            .iter()
            .map(|folder| folder.conflicts)
            .sum()
    }

    /// Open proposals this device has not signed yet and may approve.
    pub(super) fn awaiting_me(&self) -> Vec<&ProposalRow> {
        let Some(me) = self.me().filter(|me| me.admin) else {
            return Vec::new();
        };
        self.proposals
            .iter()
            .filter(|row| !row.signers.contains(&me.name))
            .collect()
    }

    pub(super) fn folder(&self, id: &str) -> Option<&FolderRow> {
        self.status.folders.iter().find(|folder| folder.id == id)
    }

    /// The other devices in the spec that are connected, and how many others there are.
    fn online(&self) -> (usize, usize) {
        let others = self.devices.iter().filter(|device| !device.this_device);
        let total = others.clone().count();
        (others.filter(|device| device.connected).count(), total)
    }

    /// One line describing a proposal's change.
    pub(super) fn proposal_summary(&self, row: &ProposalRow) -> String {
        let lines: Vec<String> = self
            .spec
            .as_ref()
            .map(|head| {
                proposal_change_list(head, &row.body)
                    .iter()
                    .map(SpecChange::sentence)
                    .collect()
            })
            .unwrap_or_default();
        match lines.as_slice() {
            [] => "no changes".to_owned(),
            [one] => one.clone(),
            [first, rest @ ..] => format!("{first} (+{} more)", rest.len()),
        }
    }
}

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

pub(super) async fn overview(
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

/// A cluster-wide warning shown in Overview's "Needs you" and as a callout on `/cluster`.
pub(super) struct ClusterWarning {
    pub id: &'static str,
    pub bad: bool,
    pub title: &'static str,
    /// Short action line for Overview's single-line "Needs you" row.
    pub brief: String,
    /// Full guidance for the `/cluster` callout.
    pub detail: String,
}

/// Active cluster-wide warnings from `status`, worst first.
pub(super) fn cluster_warnings(status: &StatusReply) -> Vec<ClusterWarning> {
    let mut warnings = Vec::new();
    if status.competing_root_rotations {
        warnings.push(ClusterWarning {
            id: "cluster-rotations",
            bad: true,
            title: "Competing root rotations; cluster changes are frozen.",
            brief: "Two root rotations compete until one side's root signs a merge.".to_owned(),
            detail: "Two root rotations compete on different branches until one side's root signs \
                     a merge."
                .to_owned(),
        });
    }
    if status.cluster_changes_conflict {
        warnings.push(ClusterWarning {
            id: "cluster-fork",
            bad: true,
            title: "Cluster changes conflict; cluster changes are frozen.",
            brief: "Resolve with syncroh cluster export and syncroh cluster apply.".to_owned(),
            detail: "Resolve with syncroh cluster export, then syncroh cluster apply to merge the \
                     conflicting head."
                .to_owned(),
        });
    }
    if status.pruned_history_conflict {
        warnings.push(ClusterWarning {
            id: "cluster-pruned",
            bad: true,
            title: "An entry arrived for pruned history; cluster changes are frozen.",
            brief: "Resolve with syncroh cluster export and syncroh cluster apply.".to_owned(),
            detail: "Resolve with syncroh cluster export, then syncroh cluster apply to merge."
                .to_owned(),
        });
    }
    if let Some(root) = &status.root_rotated_to {
        warnings.push(ClusterWarning {
            id: "cluster-root-rotated",
            bad: false,
            title: "The cluster root rotated.",
            brief: format!(
                "Update [cluster] root to sha384:{} in syncroh.toml and restart.",
                short_fingerprint(root)
            ),
            detail: format!(
                "Update [cluster] root to {root} in syncroh.toml and restart the daemon; until \
                 then a leaked old root could still disrupt this device."
            ),
        });
    }
    warnings
}

fn overview_main(context: &mut Cx<'_>) -> String {
    let snapshot = context.snapshot;
    let needs = needs_rows(context);
    let (online, others) = snapshot.online();
    let overall = states::overall(&states::Overall {
        folders: &snapshot.status.folders,
        enrolled: snapshot.status.enrolled,
        needs: needs.len(),
        connected: online,
        others,
    });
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

/// The "Needs you" rows, worst first: cluster warnings, stopped folders, held deletes,
/// out-of-sync paths, conflicts, proposals.
fn needs_rows(context: &mut Cx<'_>) -> Vec<String> {
    let snapshot = context.snapshot;
    let mut rows = Vec::new();
    for warning in cluster_warnings(&snapshot.status) {
        let text = format!("{} {}", warning.title, warning.brief);
        rows.push(rows::need_row(
            warning.id,
            "Cluster",
            "/cluster",
            &text,
            Vec::new(),
        ));
    }
    for folder in snapshot.status.folders.iter().filter(|f| states::broken(f)) {
        rows.push(rows::need_row(
            &format!("folder-broken-{}", folder.id),
            &folder.id,
            &format!("/folders/{}", url_part(&folder.id)),
            states::reason(folder),
            Vec::new(),
        ));
    }
    for folder in &snapshot.status.folders {
        let text = if let Some(held) = states::held(folder) {
            let n = folder.held_deletes.count;
            match held {
                states::Held::Local => format!(
                    "The delete guard holds {} on this device. Nothing was sent to {}.",
                    count(n, "delete"),
                    rows::names_or(&folder.shared_with, "any other device")
                ),
                states::Held::Incoming => format!(
                    "The delete guard holds {} from other devices.",
                    count(n, "delete")
                ),
            }
        } else if folder.out_of_sync.count > 0 {
            format!(
                "{} differ from the cluster on this send-only device.",
                count(folder.out_of_sync.count, "path")
            )
        } else if folder.state.starts_with("paused:") {
            format!("Paused: {}.", states::reason(folder))
        } else {
            continue;
        };
        let controls = super::controls::folder_controls(context, folder)
            .into_iter()
            .filter(|control| control.enabled() && control.key != Some('w'))
            .collect();
        rows.push(rows::need_row(
            &format!("folder-{}", folder.id),
            &folder.id,
            &format!("/folders/{}", url_part(&folder.id)),
            &text,
            controls,
        ));
    }
    let conflicts = snapshot.conflicts();
    if conflicts > 0 {
        let by_folder: Vec<String> = snapshot
            .status
            .folders
            .iter()
            .filter(|folder| folder.conflicts > 0)
            .map(|folder| format!("{} {}", folder.id, folder.conflicts))
            .collect();
        let text = format!(
            "{}: {}.",
            if conflicts == 1 {
                "1 conflict copy".to_owned()
            } else {
                format!("{conflicts} conflict copies")
            },
            by_folder.join(", ")
        );
        rows.push(rows::need_row(
            "conflicts",
            "Conflicts",
            "/conflicts",
            &text,
            Vec::new(),
        ));
    }
    for proposal in snapshot.awaiting_me() {
        let text = format!(
            "{} proposes: {}. {} of {} approvals, expires in {}.",
            proposal.proposer,
            snapshot.proposal_summary(proposal),
            proposal.approvals,
            proposal.required,
            span(proposal.expires_s.saturating_sub(snapshot.now_s))
        );
        let approve = super::controls::approve_control(context, proposal).hidden();
        rows.push(rows::need_row(
            &format!("proposal-{}", proposal.id),
            "Proposal",
            "/proposals",
            &text,
            vec![approve],
        ));
    }
    rows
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
