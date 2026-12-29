// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! syncroh engine library over syncroh-core.

pub use syncroh_core;

pub mod api;
pub mod config;
mod files;
pub mod keys;
pub mod log_files;
pub mod news;
pub mod node;
pub mod pairing;
pub mod paths;
pub mod proposals;
pub mod protocol;
mod range_channel;
pub mod scan;
pub mod spec_rules;
pub mod spec_text;
pub mod storage;
pub mod store;
mod sync_util;
pub mod text;
pub mod transfer;
pub mod transport;
pub mod ui;

pub use node::{Node, NodeError, NodeOptions};
