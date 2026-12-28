// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Safe wrappers for the Windows API calls syncroh needs. Empty on other systems.

#![cfg(windows)]

pub mod console;
pub mod fs;
pub mod pipe;
pub mod security;
pub mod shell;

mod text;
