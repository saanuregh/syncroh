// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The single authorization point (decisions 4, 47, 50, 63): Cedar rules generated from the
//! effective spec, combined with the spec's `*.cedar` files.
//!
//! Composition is fail-closed. A request is allowed only when the generated rules alone allow
//! it (the ceiling) and, for every policy set in the spec, the generated rules plus that set's
//! files allow it. A user `forbid` therefore overrides a generated `permit`, and a user `permit`
//! can never grant more than `cluster.toml` already does.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::str::FromStr;

use cedar_policy as cedar;
use miette::Diagnostic;

use crate::crypto::Fingerprint;
use crate::spec::{ClusterSpec, EffectiveSpec, PolicyFile};

/// The schema every policy is validated against, in the Cedar schema format.
pub const SCHEMA: &str = r#"entity Group;
entity Device in [Group] { name: String };
entity Folder;
entity Cluster;
type Request = { path: String };
action Read, Write, Delete appliesTo { principal: Device, resource: Folder, context: Request };
action Admin appliesTo { principal: Device, resource: Cluster, context: Request };
"#;

const CLUSTER_ID: &str = "cluster";
const GENERATED_FILE: &str = "(generated)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Read,
    Write,
    Delete,
    Admin,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Action::Read => "Read",
            Action::Write => "Write",
            Action::Delete => "Delete",
            Action::Admin => "Admin",
        }
    }
}

/// A device, by the fingerprint of its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal(pub Fingerprint);

/// What a request acts on. `Admin` applies to `Cluster`; the other actions to folders and paths.
/// A path request reaches Cedar as its folder, with the path in `context.path`, so no entity is
/// added per request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resource {
    Cluster,
    Folder(String),
    /// A path inside a folder, relative to the folder root and separated by `/`.
    Path {
        folder: String,
        path: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Cedar errors are boxed because some are several hundred bytes.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy file {file:?} does not parse")]
    Parse {
        file: String,
        #[source]
        source: Box<cedar::ParseErrors>,
    },
    #[error("policy file {file:?} does not match the syncroh policy schema")]
    Invalid {
        file: String,
        #[source]
        source: Box<cedar::ValidationResult>,
    },
    #[error("policy file {file:?} contains a template; only static policies are supported")]
    Template { file: String },
    #[error("the built-in policy schema does not parse")]
    Schema(#[source] Box<cedar::CedarSchemaError>),
    #[error("could not build the policy entities from the spec")]
    Entities(#[source] Box<cedar::entities_errors::EntitiesError>),
    #[error("could not build the policy entities from the spec")]
    EntityAttribute(#[source] Box<cedar::EntityAttrEvaluationError>),
    #[error("could not combine the policy files")]
    PolicySet(#[source] Box<cedar::PolicySetError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// `syncroh cluster apply` refuses to sign a spec with this file. The membership log
    /// itself does not check Cedar, since a Cedar upgrade could reject an existing entry; a
    /// device given such a spec loads no policy and denies everything (`PolicyUnavailable`)
    /// until a fixed spec arrives.
    Error,
    /// The file is accepted, but something in it is likely a mistake.
    Warning,
}

/// One problem in a policy file, for `syncroh config check`. Line and column are 1-based and
/// count characters; they are absent when Cedar gives no location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDiagnostic {
    pub file: String,
    pub severity: Severity,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub message: String,
}

pub struct Authorizer {
    devices: BTreeSet<Fingerprint>,
    folders: BTreeSet<String>,
    schema: cedar::Schema,
    entities: cedar::Entities,
    /// The generated rules alone: the most any request can be granted.
    ceiling: cedar::PolicySet,
    /// The generated rules plus one policy set's user files, one entry per set.
    combined: Vec<cedar::PolicySet>,
}

impl Authorizer {
    /// Builds the rules for `spec`. Fails if any user policy file does not parse or validate,
    /// so a broken file can never be dropped silently.
    pub fn new(spec: &EffectiveSpec) -> Result<Authorizer, PolicyError> {
        let schema = schema()?;
        let generated = PolicyFile {
            name: GENERATED_FILE.to_owned(),
            source: generated_policies(spec),
        };
        let ceiling = load_file(&schema, &generated).0?;
        let mut combined = Vec::with_capacity(spec.policy_sets.len());
        for set in &spec.policy_sets {
            let mut policies = ceiling.clone();
            for file in set {
                for policy in load_file(&schema, file).0?.policies() {
                    policies
                        .add(policy.clone())
                        .map_err(|error| PolicyError::PolicySet(Box::new(error)))?;
                }
            }
            combined.push(policies);
        }
        Ok(Authorizer {
            devices: spec.devices.keys().copied().collect(),
            folders: spec.folders.keys().cloned().collect(),
            entities: entities(spec, &schema)?,
            schema,
            ceiling,
            combined,
        })
    }

    /// The only authorization check. Anything Cedar cannot evaluate cleanly is denied.
    pub fn check(&self, principal: &Principal, action: Action, resource: &Resource) -> Decision {
        if !self.devices.contains(&principal.0) {
            return Decision::Deny;
        }
        let (resource_uid, path) = match resource {
            Resource::Cluster => (uid("Cluster", CLUSTER_ID), ""),
            Resource::Folder(folder) if self.folders.contains(folder) => {
                (uid("Folder", folder), "")
            }
            Resource::Path { folder, path } if self.folders.contains(folder) => {
                (uid("Folder", folder), path.as_str())
            }
            Resource::Folder(_) | Resource::Path { .. } => return Decision::Deny,
        };
        let context = cedar::Context::from_pairs([(
            "path".to_owned(),
            cedar::RestrictedExpression::new_string(path.to_owned()),
        )]);
        let Ok(context) = context else {
            return Decision::Deny;
        };
        let request = cedar::Request::new(
            uid("Device", &principal.0.to_string()),
            uid("Action", action.name()),
            resource_uid,
            context,
            Some(&self.schema),
        );
        let Ok(request) = request else {
            return Decision::Deny;
        };
        let engine = cedar::Authorizer::new();
        let allowed = |policies: &cedar::PolicySet| {
            let response = engine.is_authorized(&request, policies, &self.entities);
            response.decision() == cedar::Decision::Allow
                && response.diagnostics().errors().next().is_none()
        };
        if allowed(&self.ceiling) && self.combined.iter().all(allowed) {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
}

/// Parses and validates every policy file of `spec`, reporting every problem found: errors,
/// which make `Authorizer::new` refuse the spec, then warnings, which do not.
pub fn validate_policies(spec: &ClusterSpec) -> Vec<PolicyDiagnostic> {
    let schema = match schema() {
        Ok(schema) => schema,
        Err(error) => {
            let message = error.to_string();
            return vec![located(GENERATED_FILE, "", Severity::Error, None, message)];
        }
    };
    let mut diagnostics = Vec::new();
    for file in &spec.policies {
        let (result, warnings) = load_file(&schema, file);
        if let Err(error) = result {
            diagnostics.extend(describe(&error, file));
        }
        diagnostics.extend(warnings);
    }
    diagnostics
}

/// The rules `cluster.toml` implies: members of a folder may read, write and delete in it,
/// receive-only members may only read, and certified admins may administer the cluster.
pub fn generated_policies(spec: &EffectiveSpec) -> String {
    let mut text = String::new();
    for (id, folder) in &spec.folders {
        let folder_uid = uid("Folder", id);
        for member in &folder.members {
            let actions = if folder.receive_only.contains(member) {
                r#"action == Action::"Read""#
            } else {
                r#"action in [Action::"Read", Action::"Write", Action::"Delete"]"#
            };
            let device = uid("Device", &member.to_string());
            let _ = writeln!(
                text,
                "permit (principal == {device}, {actions}, resource in {folder_uid});"
            );
        }
    }
    let cluster = uid("Cluster", CLUSTER_ID);
    for admin in &spec.admins {
        let device = uid("Device", &admin.to_string());
        let _ = writeln!(
            text,
            r#"permit (principal == {device}, action == Action::"Admin", resource == {cluster});"#
        );
    }
    text
}

fn schema() -> Result<cedar::Schema, PolicyError> {
    cedar::Schema::from_cedarschema_str(SCHEMA)
        .map(|(schema, _warnings)| schema)
        .map_err(|error| PolicyError::Schema(Box::new(error)))
}

/// Parses one file and validates it strictly. Policy ids are prefixed with the file name so
/// files can be combined without clashes. The warnings are returned whenever the file parses,
/// even when validation fails.
fn load_file(
    schema: &cedar::Schema,
    file: &PolicyFile,
) -> (Result<cedar::PolicySet, PolicyError>, Vec<PolicyDiagnostic>) {
    let parsed = match cedar::PolicySet::from_str(&file.source) {
        Ok(parsed) => parsed,
        Err(source) => {
            let error = PolicyError::Parse {
                file: file.name.clone(),
                source: Box::new(source),
            };
            return (Err(error), Vec::new());
        }
    };
    let result =
        cedar::Validator::new(schema.clone()).validate(&parsed, cedar::ValidationMode::Strict);
    let mut warnings: Vec<_> = result
        .validation_warnings()
        .map(|warning| diagnostic_at(file, Severity::Warning, warning))
        .collect();
    warnings.extend(
        parsed
            .policies()
            .filter(|policy| policy.effect() == cedar::Effect::Permit)
            .map(|policy| permit_warning(file, policy)),
    );
    warnings.extend(
        parsed
            .policies()
            .filter(|policy| forbids_read_by_path(policy))
            .map(|policy| path_read_warning(file, policy)),
    );
    if parsed.templates().next().is_some() {
        let error = PolicyError::Template {
            file: file.name.clone(),
        };
        return (Err(error), warnings);
    }
    if !result.validation_passed() {
        let error = PolicyError::Invalid {
            file: file.name.clone(),
            source: Box::new(result),
        };
        return (Err(error), warnings);
    }
    let mut renamed = cedar::PolicySet::new();
    for policy in parsed.policies() {
        let id = cedar::PolicyId::new(format!("{}#{}", file.name, policy.id()));
        if let Err(error) = renamed.add(policy.new_id(id)) {
            return (Err(PolicyError::PolicySet(Box::new(error))), warnings);
        }
    }
    (Ok(renamed), warnings)
}

/// User permits are inert because every request must also pass the generated rules alone.
fn permit_warning(file: &PolicyFile, policy: &cedar::Policy) -> PolicyDiagnostic {
    // Cedar keeps each parsed policy's source text but exposes no position for it.
    let offset = policy
        .to_cedar()
        .and_then(|text| file.source.find(text.as_str()));
    let message = "permit rules cannot grant more than cluster.toml already does, so this rule \
                   has no effect; write only forbid rules"
        .to_owned();
    located(&file.name, &file.source, Severity::Warning, offset, message)
}

/// Whether `policy` forbids `Read` under a condition on `context.path`. Devices are given a
/// folder's index whole, so a read is decided once per folder, with an empty path.
fn forbids_read_by_path(policy: &cedar::Policy) -> bool {
    let is_read = |action: &cedar::EntityUid| action.to_string() == r#"Action::"Read""#;
    let covers_read = match policy.action_constraint() {
        cedar::ActionConstraint::Any => true,
        cedar::ActionConstraint::Eq(action) => is_read(&action),
        cedar::ActionConstraint::In(actions) => actions.iter().any(is_read),
    };
    // `context.path`, `context["path"]` and `context has path` all take this form in Cedar's
    // JSON policy format.
    policy.effect() == cedar::Effect::Forbid
        && covers_read
        && policy.to_json().is_ok_and(|json| {
            json.to_string()
                .contains(r#""left":{"Var":"context"},"attr":"path""#)
        })
}

fn path_read_warning(file: &PolicyFile, policy: &cedar::Policy) -> PolicyDiagnostic {
    let offset = policy
        .to_cedar()
        .and_then(|text| file.source.find(text.as_str()));
    let message = "reads are decided for a whole folder, with an empty context.path, so this \
                   rule cannot hide some paths from a device that may read the folder; its \
                   condition on context.path applies to writes and deletes only"
        .to_owned();
    located(&file.name, &file.source, Severity::Warning, offset, message)
}

fn describe(error: &PolicyError, file: &PolicyFile) -> Vec<PolicyDiagnostic> {
    let at = |diagnostic: &dyn Diagnostic| diagnostic_at(file, Severity::Error, diagnostic);
    match error {
        PolicyError::Parse { source, .. } => source.iter().map(|e| at(e)).collect(),
        PolicyError::Invalid { source, .. } => source.validation_errors().map(|e| at(e)).collect(),
        other => vec![located(
            &file.name,
            &file.source,
            Severity::Error,
            None,
            other.to_string(),
        )],
    }
}

fn diagnostic_at(
    file: &PolicyFile,
    severity: Severity,
    diagnostic: &dyn Diagnostic,
) -> PolicyDiagnostic {
    let offset = diagnostic
        .labels()
        .and_then(|mut labels| labels.next())
        .map(|label| label.offset());
    let mut message = diagnostic.to_string();
    if let Some(help) = diagnostic.help() {
        let _ = write!(message, " (help: {help})");
    }
    located(&file.name, &file.source, severity, offset, message)
}

/// Turns a byte offset into `source` into a 1-based line and character column.
fn located(
    file: &str,
    source: &str,
    severity: Severity,
    offset: Option<usize>,
    message: String,
) -> PolicyDiagnostic {
    let position = offset.map(|offset| {
        let before = source.get(..offset).unwrap_or(source);
        let line = before.matches('\n').count() + 1;
        let line_start = before.rfind('\n').map_or(0, |index| index + 1);
        (line, before[line_start..].chars().count() + 1)
    });
    PolicyDiagnostic {
        file: file.to_owned(),
        severity,
        line: position.map(|(line, _)| line),
        column: position.map(|(_, column)| column),
        message,
    }
}

fn uid(entity_type: &str, id: &str) -> cedar::EntityUid {
    let entity_type = cedar::EntityTypeName::from_str(entity_type)
        .expect("entity type names are schema constants");
    cedar::EntityUid::from_type_name_and_id(entity_type, cedar::EntityId::new(id))
}

fn entities(spec: &EffectiveSpec, schema: &cedar::Schema) -> Result<cedar::Entities, PolicyError> {
    let groups: BTreeSet<&String> = spec.devices.values().flat_map(|d| &d.groups).collect();
    let mut all: Vec<cedar::Entity> = groups
        .into_iter()
        .map(|group| cedar::Entity::new_no_attrs(uid("Group", group), HashSet::new()))
        .collect();
    for (fingerprint, device) in &spec.devices {
        let attrs = HashMap::from([(
            "name".to_owned(),
            cedar::RestrictedExpression::new_string(device.name.clone()),
        )]);
        let parents = device.groups.iter().map(|g| uid("Group", g)).collect();
        let entity = cedar::Entity::new(uid("Device", &fingerprint.to_string()), attrs, parents)
            .map_err(|error| PolicyError::EntityAttribute(Box::new(error)))?;
        all.push(entity);
    }
    all.extend(
        spec.folders
            .keys()
            .map(|id| cedar::Entity::new_no_attrs(uid("Folder", id), HashSet::new())),
    );
    all.push(cedar::Entity::new_no_attrs(
        uid("Cluster", CLUSTER_ID),
        HashSet::new(),
    ));
    // With a schema, Cedar adds the action entities itself.
    cedar::Entities::from_entities(all, Some(schema))
        .map_err(|error| PolicyError::Entities(Box::new(error)))
}
