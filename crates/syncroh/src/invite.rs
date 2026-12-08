// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh device invite` and `syncroh device join` (M3 decisions 11-13): the daemon pairs;
//! these print the invite and pass on the link or the typed words. The invite is printed only,
//! never stored, and the words are typed without being shown.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use syncroh_node::api::{Command, Reply};
use syncroh_node::pairing::{InviteLink, parse_invite_words};
use syncroh_node::syncroh_core::spec::parse_fingerprint;
use zeroize::Zeroizing;

use crate::client::{request, unexpected};
use crate::paths::Paths;
use crate::words;

pub fn invite(paths: &Paths, name: &str, folders: Vec<String>) -> Result<()> {
    let reply = request(
        paths,
        Command::DeviceInvite {
            name: name.to_owned(),
            folders,
        },
    )?;
    let Reply::Invite {
        link,
        words,
        root,
        expires_s,
    } = reply
    else {
        return Err(unexpected(reply));
    };
    let (link, words) = (Zeroizing::new(link), Zeroizing::new(words));
    out!("invite for device {name}; on that device run one of:");
    out!("  syncroh device join '<link>'");
    out!("  syncroh device join --words");
    out!("link:  {}", link.as_str());
    for (row, chunk) in words.chunks(4).enumerate() {
        let label = if row == 0 { "words: " } else { "       " };
        out!("{label}{}", chunk.join(" "));
    }
    out!("root:  {root}");
    match QrCode::new(link.as_bytes()) {
        // Light modules print as blocks, for the usual light-on-dark terminal.
        Ok(code) => out!(
            "{}",
            code.render::<Dense1x2>()
                .dark_color(Dense1x2::Light)
                .light_color(Dense1x2::Dark)
                .build()
        ),
        Err(error) => out!("(no QR code: {error})"),
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let minutes = expires_s.saturating_sub(now).div_ceil(60);
    out!("expires in {minutes} minutes; it works once");
    Ok(())
}

pub fn join(paths: &Paths, link: Option<&str>, typed: bool, root: Option<&str>) -> Result<()> {
    let expected_root = root
        .map(|root| {
            parse_fingerprint(root)
                .map_err(|error| anyhow::anyhow!("--root {root:?} is not a fingerprint: {error}"))
        })
        .transpose()?;
    let link_or_words = match (link, typed) {
        (Some(link), false) => {
            // Checked here too, so a damaged link is reported without a daemon round trip.
            InviteLink::parse(link)?;
            Zeroizing::new(link.trim().to_owned())
        }
        (None, true) => {
            let typed = words::read_invite_words()?;
            parse_invite_words(&typed)?;
            Zeroizing::new(typed.split_whitespace().collect::<Vec<_>>().join(" "))
        }
        _ => bail!("give the invite link, or --words to type its 12 words"),
    };
    let reply = request(
        paths,
        Command::DeviceJoin {
            link_or_words: link_or_words.to_string(),
        },
    )?;
    drop(link_or_words);
    let reply = match reply {
        Reply::ConfirmRoot {
            root,
            cluster_id,
            inviter,
        } => {
            out!("the inviting device {inviter} offers the cluster with root");
            out!("  {root}");
            if cluster_id != root {
                out!("  (cluster ID {cluster_id})");
            }
            match expected_root {
                Some(expected) if parse_fingerprint(&root).ok() == Some(expected) => {}
                Some(_) => bail!("that is not the root given with --root; nothing was joined"),
                None => crate::confirm(
                    "Is this the root the admin's invite shows? Join this cluster?",
                    "not joined",
                    "--root <fingerprint>",
                )?,
            }
            request(paths, Command::DeviceJoinConfirm { root })?
        }
        other => other,
    };
    let Reply::Joined { root, proposal } = reply else {
        return Err(unexpected(reply));
    };
    out!("joined the cluster with root {root}");
    match proposal {
        None => out!("this device enrolls once it reaches the inviter; see `syncroh status`"),
        Some(id) => out!(
            "adding this device waits for more admins' approvals (proposal {id}); it enrolls \
             once they approve with `syncroh cluster approve`"
        ),
    }
    Ok(())
}
