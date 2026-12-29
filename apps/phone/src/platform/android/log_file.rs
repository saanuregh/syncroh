// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The log as a file of the user.

use syncroh_phone::log_dir;
use tokio::sync::oneshot;

use super::java::java;
use super::picker::pick;
use super::{INTENT, STRING};

/// Saves the log where the user wants it; false when they went back.
pub(crate) async fn save_log() -> Result<bool, String> {
    let Some(picked) = pick("logPicker").await.map_err(|error| error.to_string())? else {
        return Ok(false);
    };
    let logs = log_dir().unwrap_or_default();
    // Not on this thread, which draws the screens: the place may be slow, such as in a cloud.
    let (done, saved) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(java(|java| {
            let logs = java.string(&logs.to_string_lossy())?;
            java.run(
                "Access",
                "saveLog",
                &format!("{INTENT}{STRING}"),
                &[picked.as_obj().into(), (&logs).into()],
            )
        }));
    });
    saved.await.map_err(|error| error.to_string())??;
    Ok(true)
}
