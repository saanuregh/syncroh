// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Safe wrappers for the Windows API calls syncroh needs. On other systems only
//! [`command_line`] is there, which calls nothing.

pub mod command_line;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod event;
#[cfg(windows)]
pub mod fs;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod shell;
#[cfg(windows)]
mod text;
