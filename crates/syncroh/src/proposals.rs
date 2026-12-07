// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `cluster proposals` and `cluster approve` (plan M2 decision 10): changes that wait for
//! more admins' approvals.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use syncroh_node::api::{Command, ProposalRow, Reply, fingerprint_text};
use syncroh_node::syncroh_core::log::EntryBody;
use syncroh_node::syncroh_core::spec::{ClusterSpec, FINGERPRINT_PREFIX};

use crate::client::{request, unexpected};
use crate::paths::Paths;
use crate::spec_dir;

/// Hex digits of a proposal id that `cluster proposals` shows.
const SHORT_ID: usize = 12;
/// Change lines a one-line summary shows before "(+N more)".
const SUMMARY_LINES: usize = 2;

pub fn list(paths: &Paths) -> Result<()> {
    let rows = proposals(paths)?;
    if rows.is_empty() {
        out!("no open proposals");
        return Ok(());
    }
    let head = crate::cluster::head_spec(paths)?;
    for row in &rows {
        out!(
            "proposal {} by {} approvals={}/{} expires-in={} {}",
            short_id(row),
            row.proposer,
            row.approvals,
            row.required,
            remaining(row.expires_s),
            summary(&changes(&head, &row.body))
        );
    }
    Ok(())
}

/// Shows the full change, then adds this device's approval.
pub fn approve(paths: &Paths, id: &str) -> Result<()> {
    let wanted = id.strip_prefix(FINGERPRINT_PREFIX).unwrap_or(id);
    let rows = proposals(paths)?;
    let matching: Vec<&ProposalRow> = rows
        .iter()
        .filter(|row| hex_id(row).starts_with(wanted))
        .collect();
    let row = match matching.as_slice() {
        [row] if !wanted.is_empty() => *row,
        [] => bail!("there is no open proposal {id}; `syncroh cluster proposals` lists them"),
        _ => bail!("{id:?} matches several proposals; give more of the id"),
    };
    let head = crate::cluster::head_spec(paths)?;
    out!(
        "proposal {} by {}, signed by {}:",
        short_id(row),
        row.proposer,
        row.signers.join(", ")
    );
    for line in changes(&head, &row.body) {
        out!("  {line}");
    }
    match request(paths, Command::ProposalApprove { id: row.id })? {
        Reply::Proposed(row) => out!("approved; needs {} more", missing(&row)),
        Reply::Applied { head, .. } => out!("approved; applied, head {head}"),
        other => return Err(unexpected(other)),
    }
    Ok(())
}

/// Prints the line for a change that became a proposal.
pub fn proposed(row: &ProposalRow) {
    let id = short_id(row);
    let more = missing(row);
    out!(
        "proposed {id}: needs {more} more approval{} (cluster approve {id} on another admin)",
        if more == 1 { "" } else { "s" }
    );
}

fn proposals(paths: &Paths) -> Result<Vec<ProposalRow>> {
    match request(paths, Command::ProposalList)? {
        Reply::Proposals(rows) => Ok(rows),
        other => Err(unexpected(other)),
    }
}

fn missing(row: &ProposalRow) -> usize {
    row.required.saturating_sub(row.approvals)
}

fn hex_id(row: &ProposalRow) -> String {
    let text = row.id.to_string();
    text.strip_prefix(FINGERPRINT_PREFIX)
        .unwrap_or(&text)
        .to_owned()
}

fn short_id(row: &ProposalRow) -> String {
    hex_id(row).chars().take(SHORT_ID).collect()
}

/// The proposed change as `cluster diff` lines against the head it builds on.
fn changes(head: &ClusterSpec, body: &EntryBody) -> Vec<String> {
    match body {
        EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. } => {
            spec_dir::diff(head, spec)
        }
        EntryBody::AdminRevoke { device } => {
            let name = head
                .devices
                .iter()
                .find(|entry| entry.fingerprint == *device)
                .map_or_else(|| fingerprint_text(device), |entry| entry.name.clone());
            vec![format!("- admin certificate of {name}")]
        }
        other => vec![other.kind().to_owned()],
    }
}

fn summary(lines: &[String]) -> String {
    let mut text = lines
        .iter()
        .take(SUMMARY_LINES)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if lines.len() > SUMMARY_LINES {
        text += &format!(" (+{} more)", lines.len() - SUMMARY_LINES);
    }
    if lines.is_empty() {
        text = "no changes".to_owned();
    }
    text
}

fn remaining(expires_s: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let seconds = expires_s.saturating_sub(now);
    match seconds {
        0..3600 => format!("{}m", seconds / 60),
        3600..86_400 => format!("{}h", seconds / 3600),
        _ => format!("{}d", seconds / 86_400),
    }
}
