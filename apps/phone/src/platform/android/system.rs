// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the engine needs from Android.

use std::path::PathBuf;
use std::sync::{Arc, LazyLock};

use nsh::jni::objects::JObject;
use syncroh_phone::KeyVault;
use syncroh_phone::phone::{AWAKE_LIMIT, Allowed, Conditions, Look, Status, System};
use tokio::sync::watch;
use tracing::error;

use super::java::{attempt, java};
use super::vault::Vault;
use super::{CONTEXT, STRING};

pub(super) static CONDITIONS: LazyLock<watch::Sender<Conditions>> =
    LazyLock::new(|| watch::Sender::new(Conditions::UNKNOWN));

struct Android {
    home: PathBuf,
}

pub(crate) fn start() -> Result<Arc<dyn System>, String> {
    let home = java(|java| {
        let dir = java.context();
        let dir = java
            .env
            .call_method(dir, "getNoBackupFilesDir", "()Ljava/io/File;", &[])?
            .l()?;
        let path = java
            .env
            .call_method(&dir, "getPath", format!("(){STRING}"), &[])?
            .l()?;
        java.text(path)
    })?;
    java(|java| {
        let context = java.context();
        java.run("Phone", "start", CONTEXT, &[(&context).into()])
    })?;
    Ok(Arc::new(Android {
        home: PathBuf::from(home.unwrap_or_default()),
    }))
}

fn is(method: &str) -> bool {
    java(|java| java.ask("Access", method)).unwrap_or_else(|error| {
        error!(%error, "cannot ask what the user allows");
        false
    })
}

impl System for Android {
    fn home(&self) -> PathBuf {
        self.home.clone()
    }

    fn phone_name(&self) -> String {
        let name = java(|java| {
            let name = java.get("Phone", "name", "", STRING, &[])?;
            java.text(name)
        });
        name.ok().flatten().unwrap_or_default()
    }

    fn vault(&self) -> Arc<dyn KeyVault> {
        Arc::new(Vault)
    }

    fn folder_base(&self) -> Option<PathBuf> {
        None
    }

    fn watch_files(&self) -> bool {
        true
    }

    fn suspends(&self) -> bool {
        false
    }

    fn allowed(&self) -> Allowed {
        Allowed {
            files: is("files"),
            notifications: is("notifications"),
            local_network: is("localNetwork"),
            battery: is("battery"),
        }
    }

    fn conditions(&self) -> watch::Receiver<Conditions> {
        CONDITIONS.subscribe()
    }

    fn hear_local_network(&self, on: bool) {
        attempt("cannot listen on the local network", |java| {
            java.run("Phone", "hearLocalNetwork", "Z", &[on.into()])
        });
    }

    fn keep_awake(&self, on: bool) {
        let limit = i64::try_from(AWAKE_LIMIT.as_millis()).unwrap_or(i64::MAX);
        attempt("cannot keep the phone awake", |java| {
            java.run("Phone", "keepAwake", "ZJ", &[on.into(), limit.into()])
        });
    }

    fn run_in_background(&self, on: bool) {
        attempt("cannot run in the background", |java| {
            java.run("Phone", "runInBackground", "Z", &[on.into()])
        });
    }

    fn show_status(&self, status: &Status) {
        let icon = match status.look {
            Look::Synced => "ic_synced",
            Look::Syncing => "ic_syncing",
            Look::Paused => "ic_paused",
            Look::Off => "ic_off",
            Look::NeedsYou => "ic_needs_you",
            Look::Broken => "ic_broken",
        };
        attempt("cannot show the state", |java| {
            let title = java.string(&status.title)?;
            let detail = match &status.detail {
                Some(detail) => java.string(detail)?,
                None => JObject::null(),
            };
            let icon = java.string(icon)?;
            java.run(
                "Notes",
                "setStatus",
                &format!("{STRING}{STRING}{STRING}"),
                &[(&title).into(), (&detail).into(), (&icon).into()],
            )
        });
    }

    fn needs_you(&self, title: &str, text: &str) {
        attempt("cannot notify the user", |java| {
            let (title, text) = (java.string(title)?, java.string(text)?);
            java.run(
                "Notes",
                "needsYou",
                &format!("{STRING}{STRING}"),
                &[(&title).into(), (&text).into()],
            )
        });
    }

    fn nothing_needs_you(&self) {
        attempt("cannot take a notification away", |java| {
            java.run("Notes", "nothingNeedsYou", "", &[])
        });
    }
}
