// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// This binary needs only some of the fixtures `common` re-exports.
#[allow(unused_imports)]
mod common;

use common::*;
use syncroh_core::policy::{
    Action, Authorizer, Decision, PolicyError, Principal, Resource, Severity, validate_policies,
};

const ALL_ACTIONS: [Action; 4] = [Action::Read, Action::Write, Action::Delete, Action::Admin];

/// `laptop` and `desk` are admins; `phone` shares `photos` through the `family` group; `nas`
/// shares it receive-only; `tv` is enrolled but not on `photos`.
struct Setup {
    root: SigningKey,
    log: Log,
    laptop: Device,
    desk: Device,
    phone: Device,
    nas: Device,
    tv: Device,
}

fn setup() -> Setup {
    let root = key(1, "root");
    let mut log = Log::verify_from_root(&fp(&root), &[genesis(&root)]).unwrap();
    let [laptop, desk, phone, nas, tv] = [
        ("laptop", 2),
        ("desk", 3),
        ("phone", 4),
        ("nas", 5),
        ("tv", 6),
    ]
    .map(|(name, seed)| Device::new(name, seed));
    log.append(cert(&laptop), &root).unwrap();
    log.append(cert(&desk), &root).unwrap();
    let mut s = Setup {
        root,
        log,
        laptop,
        desk,
        phone,
        nas,
        tv,
    };
    let spec = s.spec(true, &[]);
    s.log.apply(spec, &s.root).unwrap();
    s
}

fn device_toml(device: &Device, groups: &str) -> String {
    let fingerprint = device.fp().to_string();
    format!(
        "\n[[device]]\nname = {:?}\nfingerprint = \"sha384:{fingerprint}\"\nendpoint_id = \"{}\"\ngroups = [{groups}]\n",
        device.name,
        &fingerprint[..64]
    )
}

impl Setup {
    /// The cluster spec on the current head, with or without `tv`, plus `.cedar` files.
    fn spec(&self, with_tv: bool, policies: &[(&str, &str)]) -> ClusterSpec {
        self.spec_on(self.log.head(), with_tv, policies)
    }

    fn spec_on(&self, base: LogHash, with_tv: bool, policies: &[(&str, &str)]) -> ClusterSpec {
        let mut text = format!("format = 1\nbase = \"{base}\"\nadmins = [\"laptop\", \"desk\"]\n");
        text += &device_toml(&self.laptop, "");
        text += &device_toml(&self.desk, "");
        text += &device_toml(&self.phone, "\"family\"");
        text += &device_toml(&self.nas, "");
        if with_tv {
            text += &device_toml(&self.tv, "");
        }
        text += "\n[[folder]]\nid = \"photos\"\ndevices = [\"laptop\", \"nas\"]\n\
                 groups = [\"family\"]\nreceive_only = [\"nas\"]\n";
        let mut files = vec![SpecFile {
            name: "cluster.toml".to_owned(),
            contents: text,
        }];
        files.extend(policies.iter().map(|(name, source)| SpecFile {
            name: (*name).to_owned(),
            contents: (*source).to_owned(),
        }));
        parse_spec_dir(&SpecFiles { files }).unwrap()
    }

    fn authorizer(&self) -> Authorizer {
        Authorizer::new(&self.log.current_spec()).unwrap()
    }
}

fn check(auth: &Authorizer, device: &Device, action: Action, resource: &Resource) -> Decision {
    auth.check(&Principal(device.fp()), action, resource)
}

fn photos() -> Resource {
    Resource::Folder("photos".to_owned())
}

fn photo(path: &str) -> Resource {
    Resource::Path {
        folder: "photos".to_owned(),
        path: path.to_owned(),
    }
}

#[test]
fn shared_device_may_read_and_write() {
    let s = setup();
    let auth = s.authorizer();
    for device in [&s.laptop, &s.phone] {
        for action in [Action::Read, Action::Write, Action::Delete] {
            for resource in [photos(), photo("2026/beach.jpg")] {
                assert_eq!(check(&auth, device, action, &resource), Decision::Allow);
            }
        }
    }
    assert_eq!(
        check(&auth, &s.laptop, Action::Admin, &Resource::Cluster),
        Decision::Allow
    );
    assert_eq!(
        check(&auth, &s.phone, Action::Admin, &Resource::Cluster),
        Decision::Deny
    );
    assert_eq!(
        check(&auth, &s.laptop, Action::Admin, &photos()),
        Decision::Deny
    );
    let missing = Resource::Folder("music".to_owned());
    assert_eq!(
        check(&auth, &s.laptop, Action::Read, &missing),
        Decision::Deny
    );
}

#[test]
fn unlisted_device_denied() {
    let mut s = setup();
    let permissive = "permit (principal, action, resource);";
    let spec = s.spec(true, &[("open.cedar", permissive)]);
    s.log.apply(spec, &s.root).unwrap();
    let auth = s.authorizer();
    let stranger = Device::new("stranger", 9);
    for action in [Action::Read, Action::Write, Action::Delete] {
        assert_eq!(check(&auth, &s.tv, action, &photos()), Decision::Deny);
        assert_eq!(check(&auth, &s.tv, action, &photo("a.jpg")), Decision::Deny);
        assert_eq!(check(&auth, &stranger, action, &photos()), Decision::Deny);
    }
    assert_eq!(
        check(&auth, &s.tv, Action::Admin, &Resource::Cluster),
        Decision::Deny
    );
}

#[test]
fn receive_only_device_cannot_write_or_delete() {
    let mut s = setup();
    let allow_nas_writes = r#"permit (principal, action == Action::"Write", resource)
        when { principal.name == "nas" };"#;
    let spec = s.spec(true, &[("nas.cedar", allow_nas_writes)]);
    s.log.apply(spec, &s.root).unwrap();
    let auth = s.authorizer();
    for resource in [photos(), photo("a.jpg")] {
        assert_eq!(
            check(&auth, &s.nas, Action::Read, &resource),
            Decision::Allow
        );
        assert_eq!(
            check(&auth, &s.nas, Action::Write, &resource),
            Decision::Deny
        );
        assert_eq!(
            check(&auth, &s.nas, Action::Delete, &resource),
            Decision::Deny
        );
    }
}

#[test]
fn user_forbid_overrides_generated_permit() {
    let mut s = setup();
    let private = r#"forbid (principal in Group::"family", action, resource in Folder::"photos")
        when { context.path like "private/*" };"#;
    let spec = s.spec(true, &[("private.cedar", private)]);
    s.log.apply(spec, &s.root).unwrap();
    let auth = s.authorizer();
    let hidden = photo("private/diary.jpg");
    for action in [Action::Read, Action::Write, Action::Delete] {
        assert_eq!(check(&auth, &s.phone, action, &hidden), Decision::Deny);
        assert_eq!(check(&auth, &s.laptop, action, &hidden), Decision::Allow);
        assert_eq!(
            check(&auth, &s.phone, action, &photo("public/a.jpg")),
            Decision::Allow
        );
        assert_eq!(check(&auth, &s.phone, action, &photos()), Decision::Allow);
    }

    // During a fork, a forbid on either branch applies.
    let base = s.log.head();
    let no_laptop_writes = r#"forbid (principal, action == Action::"Write", resource)
        when { principal.name == "laptop" };"#;
    let branch_a = s.spec_on(base, true, &[("private.cedar", private)]);
    let branch_a = signed(
        base,
        EntryBody::SpecUpdate { spec: branch_a },
        &s.laptop.key,
    );
    let branch_b = s.spec_on(base, true, &[("laptop.cedar", no_laptop_writes)]);
    let branch_b = signed(base, EntryBody::SpecUpdate { spec: branch_b }, &s.desk.key);
    s.log.accept(branch_a).unwrap();
    assert_eq!(s.log.accept(branch_b).unwrap(), Accepted::Forked);
    let auth = s.authorizer();
    assert_eq!(
        check(&auth, &s.phone, Action::Read, &hidden),
        Decision::Deny
    );
    assert_eq!(
        check(&auth, &s.laptop, Action::Write, &photo("a.jpg")),
        Decision::Deny
    );
    assert_eq!(
        check(&auth, &s.laptop, Action::Read, &photo("a.jpg")),
        Decision::Allow
    );
}

#[test]
fn invalid_user_policy_reported_by_validate() {
    let mut s = setup();
    let good = r#"forbid (principal, action == Action::"Delete", resource);"#;
    let syntax = "forbid (principal, action, resource)\n";
    let schema = "forbid (principal, action, resource)\n  when { principal.colour == \"red\" };";
    let permit = "// Grants nothing beyond cluster.toml.\npermit (principal, action, resource);";
    // The second letter is CYRILLIC SMALL LETTER A, so the rule never matches `nas`.
    let confusable =
        "forbid (principal, action, resource) when { principal.name == \"n\u{430}s\" };";
    // A Read rule on paths is accepted without a warning.
    let path_read = "// Keeps private paths from family.\nforbid (principal, action, resource)\n  \
                     when { context.path like \"private/*\" };";
    let files = [
        ("confusable.cedar", confusable),
        ("good.cedar", good),
        ("path_read.cedar", path_read),
        ("permit.cedar", permit),
        ("schema.cedar", schema),
        ("syntax.cedar", syntax),
    ];
    let spec = s.spec(true, &files);

    let diagnostics = validate_policies(&spec);
    let summary: Vec<_> = diagnostics
        .iter()
        .map(|d| (d.file.as_str(), d.severity, d.line))
        .collect();
    assert_eq!(
        summary,
        [
            ("confusable.cedar", Severity::Warning, Some(1)),
            ("permit.cedar", Severity::Warning, Some(2)),
            ("schema.cedar", Severity::Error, Some(2)),
            ("syntax.cedar", Severity::Error, Some(1)),
        ],
        "{diagnostics:#?}"
    );
    assert!(
        diagnostics[1].message.contains("no effect"),
        "{diagnostics:#?}"
    );
    assert!(
        diagnostics[2].message.contains("colour"),
        "{diagnostics:#?}"
    );

    s.log.apply(spec, &s.root).unwrap();
    let error = Authorizer::new(&s.log.current_spec()).err().unwrap();
    assert!(
        matches!(&error, PolicyError::Invalid { file, .. } if file == "schema.cedar"),
        "{error:?}"
    );
    assert!(std::error::Error::source(&error).is_some());

    // Warnings alone do not stop the authorizer.
    let warned = s.spec(true, &files[..4]);
    let diagnostics = validate_policies(&warned);
    assert_eq!(diagnostics.len(), 2, "{diagnostics:#?}");
    assert!(diagnostics.iter().all(|d| d.severity == Severity::Warning));
    s.log.apply(warned, &s.root).unwrap();
    let auth = s.authorizer();
    assert_eq!(
        check(&auth, &s.nas, Action::Read, &photos()),
        Decision::Allow
    );

    let fixed = s.spec(true, &[("good.cedar", good)]);
    assert!(validate_policies(&fixed).is_empty());
}

#[test]
fn reads_depend_on_path_only_for_path_read_forbids() {
    let mut s = setup();
    let depends = |s: &mut Setup, source: &str| {
        let spec = s.spec(true, &[("rule.cedar", source)]);
        s.log.apply(spec, &s.root).unwrap();
        s.authorizer().reads_depend_on_path()
    };
    assert!(!s.authorizer().reads_depend_on_path());
    let path_read =
        r#"forbid (principal, action, resource) when { context.path like "private/*" };"#;
    assert!(depends(&mut s, path_read));
    let path_write = r#"forbid (principal, action == Action::"Write", resource)
        when { context.path like "private/*" };"#;
    assert!(!depends(&mut s, path_write));
    let folder_read = r#"forbid (principal, action == Action::"Read", resource in Folder::"photos")
        when { principal.name == "nas" };"#;
    assert!(!depends(&mut s, folder_read));
}

#[test]
fn removed_device_denied_everything() {
    let mut s = setup();
    let auth = s.authorizer();
    assert_eq!(
        check(&auth, &s.phone, Action::Read, &photos()),
        Decision::Allow
    );

    let permissive = "permit (principal, action, resource);";
    let mut spec = s.spec(true, &[("open.cedar", permissive)]);
    spec.devices.retain(|device| device.name != "phone");
    spec.folders[0].groups.clear();
    s.log.apply(spec, &s.root).unwrap();
    let auth = s.authorizer();
    for action in ALL_ACTIONS {
        for resource in [photos(), photo("a.jpg"), Resource::Cluster] {
            assert_eq!(check(&auth, &s.phone, action, &resource), Decision::Deny);
        }
    }
    assert_eq!(
        check(&auth, &s.laptop, Action::Write, &photos()),
        Decision::Allow
    );
}

/// Plan M2 decision 19: `send_only` names folder members that are not receive-only, raises
/// `min_version` to 2 (version-1 log entries cannot carry it) and adds no policy rule.
#[test]
fn send_only_rules() {
    let mut s = setup();
    let parse = |folder_lines: &str| {
        let mut text = "format = 1\nadmins = [\"laptop\", \"desk\"]\n".to_owned();
        for (device, groups) in [
            (&s.laptop, ""),
            (&s.desk, ""),
            (&s.phone, "\"family\""),
            (&s.nas, ""),
        ] {
            text += &device_toml(device, groups);
        }
        text += "\n[[folder]]\nid = \"photos\"\ndevices = [\"laptop\", \"nas\"]\n";
        text += "groups = [\"family\"]\nreceive_only = [\"nas\"]\n";
        text += folder_lines;
        parse_spec_dir(&SpecFiles {
            files: vec![SpecFile {
                name: "cluster.toml".to_owned(),
                contents: text,
            }],
        })
    };
    let spec = parse("send_only = [\"phone\"]\n").unwrap();
    assert_eq!(spec.min_version, 2);
    assert_eq!(spec.folders[0].send_only, ["phone"]);
    let errors = [
        ("send_only = [\"desk\"]\n", "not a member"),
        ("send_only = [\"nas\"]\n", "both send-only and receive-only"),
        ("send_only = [\"phone\", \"phone\"]\n", "duplicate"),
    ];
    for (lines, wanted) in errors {
        let error = parse(lines).unwrap_err().to_string();
        assert!(error.contains(wanted), "{lines}: {error}");
    }
    let mut lowered = spec.clone();
    lowered.min_version = 1;
    assert!(lowered.validate().is_err());

    let mut next = s.spec(true, &[]);
    next.folders[0].send_only = vec!["phone".to_owned()];
    next.min_version = 2;
    let entry = s.log.apply(next, &s.root).unwrap();
    assert_eq!(entry.version, 2);
    assert_eq!(
        Entry::from_bytes(&entry.to_bytes().unwrap()).unwrap(),
        entry
    );
    let effective = s.log.current_spec();
    assert_eq!(effective.folders["photos"].send_only, set(&[&s.phone]));
    let auth = s.authorizer();
    for action in [Action::Read, Action::Write, Action::Delete] {
        assert_eq!(
            check(&auth, &s.phone, action, &photo("a.jpg")),
            Decision::Allow
        );
    }
}
