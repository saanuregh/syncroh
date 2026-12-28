// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::error::Error;

use syncroh_node::api::ApiError;
use syncroh_node::text::error_chain;

/// Why a call failed. The message is a full sentence or two from the engine, fit to show.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum AppError {
    #[error("{0}")]
    Failed(String),
    /// The app was stopped, or is being stopped; start it again.
    #[error("syncroh has stopped")]
    Stopped,
}

impl AppError {
    pub(crate) fn new(message: impl Into<String>) -> AppError {
        AppError::Failed(message.into())
    }

    /// The error with every cause behind it.
    pub(crate) fn from_error(error: &(dyn Error + 'static)) -> AppError {
        AppError::Failed(error_chain(error))
    }
}

impl From<ApiError> for AppError {
    fn from(error: ApiError) -> AppError {
        AppError::Failed(error.message)
    }
}
