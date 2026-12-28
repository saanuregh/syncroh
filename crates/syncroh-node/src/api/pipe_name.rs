// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The named pipe that stands for an API socket path on Windows.

use std::ffi::OsString;
use std::io;
use std::path::Path;

use syncroh_windows::security::Sid;

const PIPES: &str = r"\\.\pipe\";

/// The pipe of the daemon whose API socket is `socket`.
///
/// - `\\.\pipe\...` is that pipe.
/// - Any other path, such as the default `<state>\api.sock`, only identifies the daemon and no file
///   is made there: the pipe is `syncroh-<user's SID>-<hash of the path>`, so users do not get in
///   each other's way. The path is made absolute and lower case first, since Windows treats names
///   that differ only in case as the same. A short (8.3) name, or another way to the same directory
///   through a link, gives another pipe.
pub(super) fn pipe_name(socket: &Path) -> io::Result<OsString> {
    let absolute = std::path::absolute(socket)?;
    let text = absolute.to_string_lossy();
    if text
        .get(..PIPES.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(PIPES))
    {
        return Ok(absolute.into_os_string());
    }
    let digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.to_lowercase().as_bytes());
    let hash = crate::text::hex(&digest.as_ref()[..8]);
    Ok(format!("{PIPES}syncroh-{}-{hash}", Sid::current_user()?).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_names_one_pipe_however_it_is_written() {
        let name = |path: &str| pipe_name(Path::new(path)).unwrap().into_string().unwrap();
        let plain = name(r"C:\Users\a\state\api.sock");
        assert!(plain.starts_with(r"\\.\pipe\syncroh-S-1-5-"), "{plain}");
        assert_eq!(plain, name(r"c:\users\A\State\api.sock"));
        assert_eq!(plain, name("C:/Users/a/x/../state/api.sock"));
        assert_ne!(plain, name(r"C:\Users\b\state\api.sock"));
        assert_eq!(name(r"\\.\pipe\mine"), r"\\.\pipe\mine");
        assert_eq!(name("//./pipe/mine"), r"\\.\pipe\mine");
        // Another computer's pipe is no pipe of ours.
        assert!(name(r"\\other\pipe\mine").starts_with(r"\\.\pipe\syncroh-"));
    }
}
