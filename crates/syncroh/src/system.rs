// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What Unix and Windows do differently, behind the same names: private directories, the
//! terminal's input, the signals that end a program, and what the daemon tells its service
//! manager.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

/// What the system asks of the daemon.
pub enum Signal {
    Stop,
    /// Read `syncroh.toml` again. Windows has no such signal.
    #[cfg(unix)]
    Reload,
}
