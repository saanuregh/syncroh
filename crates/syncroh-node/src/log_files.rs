// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log files, for programs without a system log: the daemon with `--log-dir`, and the phone apps.

use std::io;
use std::path::Path;

use tracing_appender::rolling::{RollingFileAppender, Rotation};

const DAYS_KEPT: usize = 7;

/// Opens today's `syncroh.log.<date>` (UTC) in `dir` and deletes those older than a week. `dir`
/// is created for the owner only: the log names the user's files.
pub fn open(dir: &Path) -> io::Result<RollingFileAppender> {
    crate::files::create_dir_owner_only(dir)?;
    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("syncroh.log")
        .max_log_files(DAYS_KEPT)
        .build(dir)
        .map_err(io::Error::other)
}
