// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `root rotate` (plan M2 decisions 7, 8, 15): replaces the root key. Both root keys are
//! rebuilt from their words, used and wiped in this process; the daemon gets only the signed
//! rotation. The old words are needed, so lost words still cannot be replaced.

use std::path::Path;

use anyhow::{Context, Result, bail};
use syncroh_node::api::{Command, Reply, fingerprint_text};
use syncroh_node::config::{self, ConfigError};
use syncroh_node::syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
use syncroh_node::syncroh_core::log::{Entry, EntryBody};
use syncroh_node::syncroh_core::spec::parse_fingerprint;

use crate::cli::RootCommand;
use crate::client::{request, unexpected};
use crate::commands::applied;
use crate::paths::Paths;
use crate::words::{self, NewWords};

pub fn root(paths: &Paths, command: RootCommand) -> Result<()> {
    let RootCommand::Rotate {
        words_file,
        new_words_file,
    } = command;
    rotate(paths, words_file.as_deref(), new_words_file.as_deref())
}

fn rotate(paths: &Paths, words_file: Option<&Path>, new_words_file: Option<&Path>) -> Result<()> {
    if new_words_file.is_none() {
        words::check_terminal(NewWords::Rotation)?;
    }
    let plan = request(paths, Command::PrepareRootRotate)?;
    let Reply::RotationPlan {
        head,
        root,
        cluster_id,
    } = plan
    else {
        return Err(unexpected(plan));
    };
    out!("the current and the new recovery words will sign a root rotation on log head {head}");
    let seed = words::recovery_seed(words_file, "rotating the root")?;
    let old = SigningKey::from_seed(&seed, "root")?;
    drop(seed);
    if fingerprint_text(&old.public().fingerprint()) != root {
        bail!(
            "these recovery words are not the cluster's current root {root}; nothing was changed"
        );
    }
    let new_seed = match new_words_file {
        Some(path) => words::read_words_file(path)?,
        None => {
            let seed = Seed::generate()?;
            words::show_and_confirm(&seed, NewWords::Rotation)?;
            seed
        }
    };
    let new = SigningKey::from_seed(&new_seed, "root")?;
    drop(new_seed);
    let new_root = new.public().fingerprint();
    let body = EntryBody::RootRotate {
        new_root: new.public(),
    };
    let mut entry = Entry::new(head, body);
    entry.sign(&old)?;
    entry.sign(&new)?;
    drop((old, new));
    applied(request(paths, Command::RootRotate { entry })?)?;
    out!("root rotated to {}", fingerprint_text(&new_root));
    let cluster_id = parse_fingerprint(&cluster_id)
        .with_context(|| format!("the daemon sent an invalid cluster ID {cluster_id:?}"))?;
    repin(paths, &new_root, &cluster_id)
}

/// Pins this device to the new root, or says what to change where the config is managed.
fn repin(paths: &Paths, root: &Fingerprint, cluster_id: &Fingerprint) -> Result<()> {
    let config = &paths.config;
    let edit = config::prepare_rotated_root(config, root, cluster_id);
    let root = fingerprint_text(root);
    match edit {
        Ok(edit) => {
            edit.commit().with_context(|| {
                format!(
                    "{} could not be written; set cluster.root = \"{root}\" there by hand",
                    config.display()
                )
            })?;
            out!(
                "{}: cluster.root set to {root}; restart the daemon to verify from it",
                config.display()
            );
        }
        Err(ConfigError::Managed { .. }) => out!(
            "{} is managed: set [cluster] root = \"{root}\" there (NixOS: \
             services.syncroh.clusterRoot)",
            config.display()
        ),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "the root was rotated, but {} could not be updated; set cluster.root = \
                     \"{root}\" there by hand",
                    config.display()
                )
            });
        }
    }
    out!(
        "every other device keeps syncing; update their cluster.root to {root} too, and pin it \
         (with cluster.id = \"{}\") on new devices",
        fingerprint_text(cluster_id)
    );
    Ok(())
}
