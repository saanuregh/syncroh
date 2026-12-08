// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sans-IO core of syncroh: no async runtime, network, or filesystem access.

pub mod ack;
pub mod conflict;
pub mod crypto;
pub mod guard;
pub mod ignore;
pub mod index;
pub mod invite;
pub mod log;
pub mod paths;
pub mod planner;
pub mod policy;
pub mod spec;
mod wire;
