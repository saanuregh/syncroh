// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! API answers for pairing (`crate::pairing`): invites, joins and the root confirmation of a
//! words join. The link and the words cross the owner-only socket, as the user typed or is
//! shown them; they are never logged.

use std::sync::Arc;
use std::time::UNIX_EPOCH;

use syncroh_core::spec::parse_fingerprint;

use super::handlers::{Answer, failed};
use super::{ApiError, Reply, fingerprint_text};
use crate::node::Node;
use crate::pairing::{InviteLink, JoinOutcome, JoinResult, parse_invite_words};

pub(super) async fn invite(node: &Arc<Node>, name: &str, folders: &[String]) -> Answer {
    let invite = node.create_invite(name, folders).await.map_err(failed)?;
    Ok(Reply::Invite {
        link: invite.link,
        words: invite.words.iter().map(|word| (*word).to_owned()).collect(),
        root: fingerprint_text(&node.pinned_root()),
        expires_s: invite
            .expires_at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    })
}

/// A link starts with `syncroh://`; anything else is read as the 12 words.
pub(super) async fn join(node: &Node, link_or_words: &str) -> Answer {
    let scheme = "syncroh://";
    let is_link = link_or_words
        .trim_start()
        .get(..scheme.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(scheme));
    let joined = if is_link {
        let link = InviteLink::parse(link_or_words).map_err(failed)?;
        node.join(link.secret, Some(link.root), Some(link.addr))
            .await
    } else {
        let secret = parse_invite_words(link_or_words).map_err(failed)?;
        node.join(secret, None, None).await
    };
    Ok(answer(joined.map_err(failed)?))
}

pub(super) async fn confirm(node: &Node, root: &str) -> Answer {
    let root = parse_fingerprint(root)
        .map_err(|error| ApiError::new(format!("{root:?} is not a root fingerprint: {error}")))?;
    Ok(answer(node.confirm_join(root).await.map_err(failed)?))
}

fn answer(result: JoinResult) -> Reply {
    match result {
        JoinResult::Joined { root, outcome } => Reply::Joined {
            root: fingerprint_text(&root),
            proposal: match outcome {
                JoinOutcome::Added => None,
                JoinOutcome::Proposed { id } => Some(id),
            },
        },
        JoinResult::ConfirmRoot {
            root,
            cluster_id,
            inviter,
        } => Reply::ConfirmRoot {
            root: fingerprint_text(&root),
            cluster_id: fingerprint_text(&cluster_id),
            inviter: fingerprint_text(&inviter),
        },
    }
}
