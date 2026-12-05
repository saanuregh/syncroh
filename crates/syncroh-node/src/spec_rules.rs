// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rules a spec must meet before this node signs and appends it, beyond what the log itself
//! checks: every apply path goes through [`check`], and `syncroh config check` reports the
//! same findings offline through [`missing_admin`] and `validate_policies`.

use syncroh_core::policy::{Severity, validate_policies};
use syncroh_core::spec::ClusterSpec;

/// Why the spec may not be applied: it names no admin, so nobody could change the cluster
/// again without the recovery words.
pub fn missing_admin(spec: &ClusterSpec) -> Option<&'static str> {
    spec.admins.is_empty().then_some(
        "the spec names no admin; keep at least one, or no device can change the cluster \
         without the recovery words",
    )
}

/// Every refusal for `spec`, joined into one message; `Ok` when it may be applied.
pub fn check(spec: &ClusterSpec) -> Result<(), String> {
    let mut refusals: Vec<String> = missing_admin(spec).map(str::to_owned).into_iter().collect();
    let policy_errors: Vec<String> = validate_policies(spec)
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| format!("{}: {}", diagnostic.file, diagnostic.message))
        .collect();
    if !policy_errors.is_empty() {
        refusals.push(format!(
            "the spec has policy errors (run `syncroh config check`): {}",
            policy_errors.join("; ")
        ));
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals.join("; "))
    }
}
