// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app's screens. They get signals and the app's logic, and decide nothing themselves.

pub(crate) mod add_folder;
pub(crate) mod folder;
pub(crate) mod home;
pub(crate) mod join;
pub(crate) mod manage;
pub(crate) mod settings;
pub(crate) mod setup;

/// The native element that shows the camera; each system registers one.
pub(crate) const SCANNER: &str = "syncroh.scanner";
