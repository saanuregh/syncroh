// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh` without a console window, which Windows opens for every other program it starts at
//! login. `syncroh service install` registers it there; nothing else uses it.

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    syncroh::main()
}
