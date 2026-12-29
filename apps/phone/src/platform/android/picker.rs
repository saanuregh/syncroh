// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The system's screens in which the user picks a file or a folder.

use std::pin::Pin;

use nsh::activity::{self, ActivityError, ActivityResult, RESULT_OK};
use nsh::jni::objects::GlobalRef;

use super::INTENT;
use super::java::java;

type Answer = Pin<Box<dyn Future<Output = Result<ActivityResult, ActivityError>> + Send>>;

/// Starts another app's screen with the intent `Access.<picker>` makes; nothing when the user
/// went back.
pub(super) async fn pick(picker: &str) -> Result<Option<GlobalRef>, ActivityError> {
    let asked = java(|java| {
        let intent = java.get("Access", picker, "", INTENT, &[])?;
        let answer: Answer = Box::pin(activity::start_for_result(java.env, &intent));
        Ok(answer)
    });
    let answer = asked.map_err(ActivityError::Failed)?.await?;
    Ok(answer.data.filter(|_| answer.code == RESULT_OK))
}
