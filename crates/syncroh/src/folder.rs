// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh folder`: adding, listing, sharing and binding folders, and the user's answers to
//! held deletes and out-of-sync paths.

use anyhow::{Context, Result, bail};
use syncroh_node::api::{Command, Reply};

use crate::cli::FolderCommand;
use crate::client::{expect_done, request};
use crate::commands::{applied, reloaded};
use crate::paths::Paths;
use crate::status::folder_line;

pub fn folder(paths: &Paths, command: FolderCommand) -> Result<()> {
    match command {
        FolderCommand::Add { id, path, ignore } => {
            let path = std::path::absolute(&path)
                .with_context(|| format!("resolving {}", path.display()))?;
            reloaded(request(paths, Command::FolderAdd { id, path, ignore })?)
        }
        FolderCommand::List => {
            let Reply::Folders(folders) = request(paths, Command::FolderList)? else {
                bail!("the daemon sent an unexpected answer to folder list");
            };
            for folder in &folders {
                out!("{}", folder_line(folder));
            }
            Ok(())
        }
        FolderCommand::Remove { id } => reloaded(request(paths, Command::FolderRemove { id })?),
        FolderCommand::Share { id, devices } => {
            let shared = devices.join(", ");
            applied(request(
                paths,
                Command::FolderShare {
                    id: id.clone(),
                    devices,
                },
            )?)?;
            out!("shared folder {id} with {shared}");
            Ok(())
        }
        FolderCommand::Resume { id } => {
            expect_done(request(paths, Command::FolderResume { id: id.clone() })?)?;
            out!("resumed folder {id}");
            Ok(())
        }
        FolderCommand::Reject { id } => {
            expect_done(request(paths, Command::FolderReject { id: id.clone() })?)?;
            out!("rejected the held deletes in folder {id}; the files come back");
            Ok(())
        }
        FolderCommand::Override { id } => {
            expect_done(request(paths, Command::FolderOverride { id: id.clone() })?)?;
            out!(
                "pushing this device's version of folder {id}; large deletes wait for \
                 `syncroh folder resume {id}`"
            );
            Ok(())
        }
        FolderCommand::Rebind { id, yes } => rebind(paths, &id, yes),
    }
}

/// `folder rebind`: shows where the folder points and what identity file is there, warns that
/// its saved index stays, asks unless `yes`, then rebinds it.
fn rebind(paths: &Paths, id: &str, yes: bool) -> Result<()> {
    let id = id.to_owned();
    let Reply::Binding { path, found } = request(paths, Command::FolderBinding { id: id.clone() })?
    else {
        bail!("the daemon sent an unexpected answer to folder rebind");
    };
    out!("folder {id} points at {}", path.display());
    match &found {
        Some(text) => {
            out!("its .syncroh/identity names another folder or device:");
            for line in text.lines().take(10) {
                out!("  {line}");
            }
        }
        None => out!("its .syncroh/identity is missing"),
    }
    out!(
        "warning: the folder keeps its saved index. Every file it lists that is not in this \
         directory counts as deleted, on every device that shares the folder; the delete guard \
         holds large deletes until `syncroh folder resume`. Rebind only if this directory is \
         the folder's own, with its files in place."
    );
    if !yes {
        confirm_rebind()?;
    }
    expect_done(request(paths, Command::FolderRebind { id: id.clone() })?)?;
    out!("rebound folder {id}; it starts again");
    Ok(())
}

fn confirm_rebind() -> Result<()> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        bail!("not rebound: confirm in a terminal, or pass --yes");
    }
    eprint!("Rebind this folder to this directory? [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
        bail!("not rebound");
    }
    Ok(())
}
