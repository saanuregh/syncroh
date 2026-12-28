// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the tray shows, as plain data. The daemon decides the states and their words
//! ([`Overview`]); this only arranges them.

use std::path::PathBuf;

use syncroh_node::api::{FolderOverview, Health, Overview};

/// More folders than this go into a submenu, so the actions stay close to the icon.
const MAX_FOLDER_LINES: usize = 8;
/// Folder names may be 64 characters long; the menu would grow as wide as the longest one.
const MAX_NAME_CHARS: usize = 40;
/// Longer reasons are cut in the menu.
const MAX_REASON_CHARS: usize = 80;

/// What the tray knows about the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link {
    /// No answer yet since the tray started.
    Connecting,
    NotRunning,
    /// The daemon speaks another version of the API; `daemon_newer` is `None` when its answer
    /// does not say which.
    WrongVersion {
        daemon_newer: Option<bool>,
    },
    /// The daemon could not be asked, or did not answer, for this reason.
    Failed(String),
    Up(Overview),
}

/// One shape each, drawn by [`crate::icons`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconState {
    Synced,
    Syncing,
    Paused,
    NeedsYou,
    Broken,
    /// Nothing syncs now, and nothing is wrong with a folder: no daemon, or no other device.
    Off,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayModel {
    pub icon: IconState,
    pub tooltip: String,
    pub menu: Vec<Item>,
}

/// A line of the menu. Labels are the text to show; [`crate::render`] escapes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Separator,
    /// `action` is `None` for a line that only informs.
    Line {
        label: String,
        action: Option<Action>,
    },
    Check {
        label: String,
        checked: bool,
        action: Action,
    },
    Submenu {
        label: String,
        items: Vec<Item>,
    },
}

/// What a line of the menu does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    OpenUi,
    OpenFolder { id: String, path: PathBuf },
    Sync,
    SetPaused(bool),
    StartDaemon,
    RestartDaemon,
    SetAutostart(bool),
    Quit,
}

/// `autostart` says whether the tray starts at login, or is `None` when it cannot set that.
pub fn model(link: &Link, autostart: Option<bool>) -> TrayModel {
    match link {
        Link::Up(overview) => up(overview, autostart),
        Link::Connecting => without_daemon("Connecting to syncroh…", None, None),
        Link::NotRunning => without_daemon(
            "syncroh is not running",
            None,
            Some(line("Start syncroh", Action::StartDaemon)),
        ),
        // Restarting the daemon does not help here: this program is the old one.
        Link::WrongVersion {
            daemon_newer: Some(true),
        } => without_daemon("syncroh was updated; restart this tray icon", None, None),
        Link::WrongVersion { .. } => without_daemon(
            "syncroh was updated; restart it",
            None,
            Some(line("Restart syncroh", Action::RestartDaemon)),
        ),
        Link::Failed(reason) => without_daemon(
            "Cannot reach syncroh",
            Some(&one_line(reason, MAX_REASON_CHARS)),
            Some(line("Restart syncroh", Action::RestartDaemon)),
        ),
    }
}

fn without_daemon(state: &str, reason: Option<&str>, remedy: Option<Item>) -> TrayModel {
    let head = std::iter::once(state).chain(reason).map(info).collect();
    let mut actions: Vec<Item> = remedy.into_iter().collect();
    actions.push(line("Quit tray icon", Action::Quit));
    TrayModel {
        icon: IconState::Off,
        tooltip: std::iter::once(state)
            .chain(reason)
            .collect::<Vec<_>>()
            .join("\n"),
        menu: sections([head, actions]),
    }
}

fn up(overview: &Overview, autostart: Option<bool>) -> TrayModel {
    let health = overview.state.health;
    let state = first_line(overview);
    // Joining a cluster is the user's to do as well, though the daemon lists no need for it.
    let needs_user = !overview.needs.is_empty() || health == Health::NotInCluster;
    let head = Item::Line {
        label: state.clone(),
        action: needs_user.then_some(Action::OpenUi),
    };
    let sync = Item::Line {
        label: "Sync now".to_owned(),
        action: (!overview.paused).then_some(Action::Sync),
    };
    let pause = if overview.paused {
        line("Continue syncing", Action::SetPaused(false))
    } else {
        line("Pause syncing", Action::SetPaused(true))
    };
    let mut general = vec![line("Open syncroh", Action::OpenUi)];
    general.extend(autostart.map(|checked| Item::Check {
        label: "Start at login".to_owned(),
        checked,
        action: Action::SetAutostart(!checked),
    }));
    general.push(line("Quit tray icon", Action::Quit));
    TrayModel {
        icon: icon(health),
        tooltip: format!("{state}\n{}", overview.state.detail),
        menu: sections([
            vec![head],
            folder_lines(&overview.folders),
            vec![sync, pause],
            general,
        ]),
    }
}

fn icon(health: Health) -> IconState {
    match health {
        Health::Failed | Health::Stopped => IconState::Broken,
        Health::NeedsYou | Health::NotInCluster => IconState::NeedsYou,
        Health::Paused => IconState::Paused,
        Health::Fetching | Health::Syncing => IconState::Syncing,
        Health::WaitingToJoin | Health::Offline => IconState::Off,
        Health::Synced => IconState::Synced,
    }
}

/// The state, and how many devices are connected where that adds something.
fn first_line(overview: &Overview) -> String {
    let label = capitalized(&overview.state.label);
    let no_count = matches!(
        overview.state.health,
        Health::NotInCluster | Health::WaitingToJoin | Health::Offline
    );
    if no_count || overview.others == 0 {
        return label;
    }
    format!(
        "{label} · {} of {} devices online",
        overview.others_online, overview.others
    )
}

fn folder_lines(folders: &[FolderOverview]) -> Vec<Item> {
    let line = |folder: &FolderOverview| Item::Line {
        label: format!(
            "{} — {}",
            shortened(&folder.id, MAX_NAME_CHARS),
            folder.state.label
        ),
        action: Some(Action::OpenFolder {
            id: folder.id.clone(),
            path: folder.path.clone(),
        }),
    };
    if folders.len() <= MAX_FOLDER_LINES {
        return folders.iter().map(line).collect();
    }
    // `Health` orders the worst first; the sort keeps the daemon's order among equals.
    let mut worst_first: Vec<&FolderOverview> = folders.iter().collect();
    worst_first.sort_by_key(|folder| folder.state.health);
    vec![Item::Submenu {
        label: "Folders".to_owned(),
        items: worst_first.into_iter().map(line).collect(),
    }]
}

/// The sections that are not empty, with a separator between them.
fn sections(sections: impl IntoIterator<Item = Vec<Item>>) -> Vec<Item> {
    let mut menu = Vec::new();
    for section in sections.into_iter().filter(|section| !section.is_empty()) {
        if !menu.is_empty() {
            menu.push(Item::Separator);
        }
        menu.extend(section);
    }
    menu
}

fn info(label: &str) -> Item {
    Item::Line {
        label: label.to_owned(),
        action: None,
    }
}

fn line(label: &str, action: Action) -> Item {
    Item::Line {
        label: label.to_owned(),
        action: Some(action),
    }
}

pub fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// At most `max` characters, with the middle left out: names often differ only at the end.
fn shortened(name: &str, max: usize) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() <= max {
        return name.to_owned();
    }
    let tail = (max - 1) / 2;
    let head = max - 1 - tail;
    let mut short: String = chars[..head].iter().collect();
    short.push('…');
    short.extend(&chars[chars.len() - tail..]);
    short
}

/// `text` on one line of at most `max` characters.
pub fn one_line(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max {
        return line;
    }
    let mut short: String = line.chars().take(max - 1).collect();
    short.push('…');
    short
}

#[cfg(test)]
mod tests {
    use syncroh_node::api::{Need, NeedKind, State};

    use super::*;

    fn folder(id: &str, health: Health, label: &str) -> FolderOverview {
        FolderOverview {
            id: id.to_owned(),
            path: PathBuf::from("/data").join(id),
            state: State {
                health,
                label: label.to_owned(),
                detail: String::new(),
            },
        }
    }

    fn overview(health: Health, label: &str, folders: Vec<FolderOverview>) -> Overview {
        Overview {
            device: "laptop".to_owned(),
            state: State {
                health,
                label: label.to_owned(),
                detail: "The detail.".to_owned(),
            },
            paused: health == Health::Paused,
            others: 3,
            others_online: 2,
            folders,
            offered: Vec::new(),
            needs: Vec::new(),
        }
    }

    fn need(id: &str) -> Need {
        Need {
            id: id.to_owned(),
            kind: NeedKind::Folder,
            subject: "photos".to_owned(),
            text: "Held.".to_owned(),
        }
    }

    /// The menu as text: a check box as `[x]`, a line that does nothing in parentheses, a
    /// submenu's lines indented.
    fn text(items: &[Item]) -> String {
        let mut lines = Vec::new();
        for item in items {
            match item {
                Item::Separator => lines.push("---".to_owned()),
                Item::Line {
                    label,
                    action: Some(_),
                } => lines.push(label.clone()),
                Item::Line { label, .. } => lines.push(format!("({label})")),
                Item::Check { label, checked, .. } => {
                    lines.push(format!("[{}] {label}", if *checked { 'x' } else { ' ' }));
                }
                Item::Submenu { label, items } => {
                    lines.push(format!("{label}:"));
                    lines.extend(text(items).lines().map(|line| format!("  {line}")));
                }
            }
        }
        lines.join("\n")
    }

    fn up(overview: Overview) -> TrayModel {
        model(&Link::Up(overview), Some(true))
    }

    #[test]
    fn the_menu_of_a_synced_device() {
        let folders = vec![
            folder("photos", Health::Synced, "synced"),
            folder("my_notes", Health::Fetching, "fetching 3"),
        ];
        let model = up(overview(Health::Synced, "all synced", folders));
        assert_eq!(
            text(&model.menu),
            "(All synced · 2 of 3 devices online)\n---\nphotos — synced\nmy_notes — fetching 3\n\
             ---\nSync now\nPause syncing\n---\nOpen syncroh\n[x] Start at login\nQuit tray icon"
        );
        assert_eq!(
            model.tooltip,
            "All synced · 2 of 3 devices online\nThe detail."
        );
        let Item::Line { action, .. } = &model.menu[2] else {
            panic!("{:?}", model.menu[2]);
        };
        assert_eq!(
            *action,
            Some(Action::OpenFolder {
                id: "photos".to_owned(),
                path: "/data/photos".into()
            })
        );
    }

    #[test]
    fn every_link_has_its_menu() {
        let quit = "Quit tray icon";
        let wrong = |daemon_newer| Link::WrongVersion { daemon_newer };
        for (link, expected) in [
            (
                Link::Connecting,
                format!("(Connecting to syncroh…)\n---\n{quit}"),
            ),
            (
                Link::NotRunning,
                format!("(syncroh is not running)\n---\nStart syncroh\n{quit}"),
            ),
            (
                wrong(Some(false)),
                format!("(syncroh was updated; restart it)\n---\nRestart syncroh\n{quit}"),
            ),
            (
                wrong(None),
                format!("(syncroh was updated; restart it)\n---\nRestart syncroh\n{quit}"),
            ),
            // Restarting the daemon would not help: this program is the old one.
            (
                wrong(Some(true)),
                format!("(syncroh was updated; restart this tray icon)\n---\n{quit}"),
            ),
            (
                Link::Failed("refused\nby the daemon".to_owned()),
                format!(
                    "(Cannot reach syncroh)\n(refused by the daemon)\n---\nRestart syncroh\n{quit}"
                ),
            ),
        ] {
            let model = model(&link, Some(true));
            assert_eq!(text(&model.menu), expected);
            assert_eq!(model.icon, IconState::Off);
            assert!(!model.tooltip.is_empty());
        }
    }

    #[test]
    fn every_health_has_its_icon_and_first_line() {
        for (health, label, icon, line) in [
            (
                Health::Failed,
                "1 folder failed",
                IconState::Broken,
                "1 folder failed · 2 of 3 devices online",
            ),
            (
                Health::Stopped,
                "1 folder stopped",
                IconState::Broken,
                "1 folder stopped · 2 of 3 devices online",
            ),
            (
                Health::NeedsYou,
                "2 need you",
                IconState::NeedsYou,
                "2 need you · 2 of 3 devices online",
            ),
            (
                Health::Paused,
                "paused",
                IconState::Paused,
                "Paused · 2 of 3 devices online",
            ),
            (
                Health::NotInCluster,
                "not in a cluster",
                IconState::NeedsYou,
                "Not in a cluster",
            ),
            (
                Health::WaitingToJoin,
                "waiting to be added",
                IconState::Off,
                "Waiting to be added",
            ),
            (
                Health::Fetching,
                "syncing · 12 files",
                IconState::Syncing,
                "Syncing · 12 files · 2 of 3 devices online",
            ),
            (
                Health::Syncing,
                "syncing",
                IconState::Syncing,
                "Syncing · 2 of 3 devices online",
            ),
            (
                Health::Offline,
                "no device online",
                IconState::Off,
                "No device online",
            ),
            (
                Health::Synced,
                "all synced",
                IconState::Synced,
                "All synced · 2 of 3 devices online",
            ),
        ] {
            let model = up(overview(health, label, Vec::new()));
            assert_eq!(model.icon, icon, "{health:?}");
            let Item::Line { label, .. } = &model.menu[0] else {
                panic!("{:?}", model.menu[0]);
            };
            assert_eq!(label, line);
            // No folders, no empty section.
            assert_eq!(model.menu[1], Item::Separator);
            assert_ne!(model.menu[2], Item::Separator);
        }
    }

    #[test]
    fn a_device_alone_in_its_cluster_counts_no_devices() {
        let mut alone = overview(Health::Synced, "all synced", Vec::new());
        (alone.others, alone.others_online) = (0, 0);
        assert!(text(&up(alone).menu).starts_with("(All synced)\n"));
    }

    #[test]
    fn the_first_line_opens_the_ui_only_when_something_needs_the_user() {
        let first = |overview: Overview| up(overview).menu.swap_remove(0);
        let action = |item: Item| match item {
            Item::Line { action, .. } => action,
            other => panic!("{other:?}"),
        };
        let mut waiting = overview(Health::NeedsYou, "1 need you", Vec::new());
        waiting.needs = vec![need("folder-photos")];
        assert_eq!(action(first(waiting)), Some(Action::OpenUi));
        // Nothing is listed as a need before the device joined, yet only the user can join it.
        let new = overview(Health::NotInCluster, "not in a cluster", Vec::new());
        assert_eq!(action(first(new)), Some(Action::OpenUi));
        let synced = overview(Health::Synced, "all synced", Vec::new());
        assert_eq!(action(first(synced)), None);
    }

    #[test]
    fn a_paused_device_offers_to_continue() {
        let menu = text(&up(overview(Health::Paused, "paused", Vec::new())).menu);
        assert!(
            menu.contains("\n(Sync now)\nContinue syncing\n"),
            "a paused device syncs nothing: {menu}"
        );
        // The user's pause can hide behind a worse state.
        let mut both = overview(Health::NeedsYou, "1 need you", Vec::new());
        both.paused = true;
        assert!(text(&up(both).menu).contains("\nContinue syncing\n"));
    }

    #[test]
    fn many_folders_go_into_a_submenu_unhealthy_ones_first() {
        let many = |count: usize| -> Vec<FolderOverview> {
            (0..count)
                .map(|n| match n {
                    3 => folder("f3", Health::Fetching, "fetching 1"),
                    5 => folder("f5", Health::Failed, "failed"),
                    _ => folder(&format!("f{n}"), Health::Synced, "synced"),
                })
                .collect()
        };
        let eight = text(&up(overview(Health::Failed, "1 folder failed", many(8))).menu);
        assert!(eight.contains("---\nf0 — synced\nf1 — synced\n"), "{eight}");
        let nine = text(&up(overview(Health::Failed, "1 folder failed", many(9))).menu);
        assert!(
            nine.contains(
                "---\nFolders:\n  f5 — failed\n  f3 — fetching 1\n  f0 — synced\n  f1 — synced\n"
            ),
            "{nine}"
        );
    }

    #[test]
    fn a_long_name_keeps_its_start_and_end() {
        let long = format!("{}-2026", "ü".repeat(59));
        let menu = text(
            &up(overview(
                Health::Synced,
                "all synced",
                vec![folder(&long, Health::Synced, "synced")],
            ))
            .menu,
        );
        let line = menu.lines().nth(2).unwrap();
        let name = line.strip_suffix(" — synced").unwrap();
        assert_eq!(name.chars().count(), MAX_NAME_CHARS);
        assert!(name.starts_with("üü") && name.ends_with("-2026") && name.contains('…'));
    }

    #[test]
    fn start_at_login_is_missing_where_the_tray_cannot_set_it() {
        let link = Link::Up(overview(Health::Synced, "all synced", Vec::new()));
        assert!(!text(&model(&link, None).menu).contains("Start at login"));
        assert!(text(&model(&link, Some(false)).menu).contains("[ ] Start at login"));
    }
}
