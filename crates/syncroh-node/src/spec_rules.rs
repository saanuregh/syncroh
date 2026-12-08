// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rules a spec must meet before this node signs and appends it, beyond what the log itself
//! checks: every apply path goes through [`check`], and `syncroh config check` reports the
//! same findings offline through [`missing_admin`] and `validate_policies`.

use syncroh_core::policy::{Severity, validate_policies};
use syncroh_core::spec::{ClusterSpec, FolderEntry};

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

/// Adds `devices` to folder `id` in `spec` (`folder share`, invites); returns whether any was
/// not a member yet. A folder new to the spec gets an entry with `holder` first, the device
/// that holds the folder and shares it, so sharing does not shut it out of its own folder.
pub(crate) fn share_folder(
    spec: &mut ClusterSpec,
    id: &str,
    devices: &[String],
    holder: Option<String>,
) -> bool {
    let folder = match spec.folders.iter_mut().position(|folder| folder.id == id) {
        Some(index) => &mut spec.folders[index],
        None => {
            spec.folders.push(FolderEntry {
                id: id.to_owned(),
                devices: holder.into_iter().collect(),
                groups: Vec::new(),
                receive_only: Vec::new(),
                send_only: Vec::new(),
            });
            spec.folders.last_mut().expect("just pushed")
        }
    };
    let before = folder.devices.len();
    for name in devices {
        if !folder.devices.contains(name) {
            folder.devices.push(name.clone());
        }
    }
    folder.devices.len() != before
}
