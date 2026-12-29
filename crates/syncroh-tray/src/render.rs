// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Draws a [`TrayModel`] with the system's own menu.

use std::collections::HashMap;

use anyhow::{Context, Result};
use tray_icon::menu::{
    CheckMenuItem, IsMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::icons::{self, Ink};
use crate::model::{Action, IconState, Item, TrayModel};

/// The one size handed to the system, which scales it to the panel: 48 suits 24 and 48 exactly
/// on Linux, 32 is what Windows takes, and macOS shows 44 as 22 points on a Retina screen.
const ICON_SIZE: u32 = if cfg!(windows) {
    32
} else if cfg!(target_os = "macos") {
    44
} else {
    48
};
const INK: Ink = if cfg!(target_os = "macos") {
    Ink::Template
} else {
    Ink::Colour
};
/// Windows shows at most 127 UTF-16 units and cuts longer texts without ending them.
const MAX_TOOLTIP_UNITS: usize = 127;

pub struct Renderer {
    tray: TrayIcon,
    /// The model on display; `None` when the menu may differ from it.
    shown: Option<TrayModel>,
    lines: Vec<Line>,
    actions: HashMap<MenuId, Action>,
    /// Every menu gets new ids, so a click on one that was just replaced does nothing instead
    /// of what has taken its place.
    menus: u64,
}

/// A line on display that can change its text in place.
enum Line {
    Separator,
    Plain(MenuItem),
    Check(CheckMenuItem),
    Submenu(Submenu, Vec<Line>),
}

impl Renderer {
    /// Puts the icon into the panel. On Linux it also succeeds without a panel, and the icon
    /// appears as soon as there is one.
    pub fn new(model: &TrayModel) -> Result<Renderer> {
        let builder = TrayIconBuilder::new()
            .with_id(crate::APP_ID)
            // On Windows a left click opens the web UI; on macOS menus open on any click.
            .with_menu_on_left_click(!cfg!(windows))
            .with_tooltip(tooltip(&model.tooltip));
        // A title is text beside the icon on macOS, but the item's name on Linux.
        #[cfg(target_os = "linux")]
        let builder = builder.with_title("syncroh");
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon(model.icon)?);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon(model.icon)?);
        let mut renderer = Renderer {
            tray: builder.build().context("adding the tray icon")?,
            shown: None,
            lines: Vec::new(),
            actions: HashMap::new(),
            menus: 0,
        };
        renderer.show(model);
        Ok(renderer)
    }

    /// Changes only what differs from what is on display, and keeps an open menu open when just
    /// its texts change. The panel can be away for a moment, as when Windows starts its taskbar
    /// again, so what fails now is drawn anew the next time.
    pub fn show(&mut self, model: &TrayModel) {
        if let Err(error) = self.draw(model) {
            eprintln!("drawing the tray icon: {error:#}");
        }
    }

    fn draw(&mut self, model: &TrayModel) -> Result<()> {
        let shown = self.shown.take();
        if shown.as_ref() == Some(model) {
            self.shown = shown;
            return Ok(());
        }
        if shown.as_ref().map(|shown| shown.icon) != Some(model.icon) {
            let icon = Some(icon(model.icon)?);
            #[cfg(target_os = "macos")]
            self.tray.set_icon_templated(icon)?;
            #[cfg(not(target_os = "macos"))]
            self.tray.set_icon(icon)?;
        }
        if shown.as_ref().map(|shown| &shown.tooltip) != Some(&model.tooltip) {
            self.tray.set_tooltip(Some(tooltip(&model.tooltip)))?;
        }
        match shown {
            Some(shown) if same_lines(&shown.menu, &model.menu) => {
                update(&self.lines, &shown.menu, &model.menu);
            }
            _ => self.replace_menu(&model.menu)?,
        }
        self.shown = Some(model.clone());
        Ok(())
    }

    /// The menu no longer shows its model: a click ticked a check box by itself.
    pub fn forget(&mut self) {
        self.shown = None;
    }

    pub fn action(&self, id: &MenuId) -> Option<Action> {
        self.actions.get(id).cloned()
    }

    fn replace_menu(&mut self, items: &[Item]) -> Result<()> {
        self.menus += 1;
        self.actions.clear();
        let menu = Menu::new();
        let mut lines = Vec::new();
        for item in items {
            let line = self.line(item)?;
            menu.append(line.item(&PredefinedMenuItem::separator()))?;
            lines.push(line);
        }
        self.tray.set_menu(Some(Box::new(menu)));
        self.lines = lines;
        Ok(())
    }

    fn line(&mut self, item: &Item) -> Result<Line> {
        Ok(match item {
            Item::Separator => Line::Separator,
            Item::Line { label, action } => Line::Plain(MenuItem::with_id(
                self.id(action.as_ref()),
                escaped(label),
                action.is_some(),
                None,
            )),
            Item::Check {
                label,
                checked,
                action,
            } => Line::Check(CheckMenuItem::with_id(
                self.id(Some(action)),
                escaped(label),
                true,
                *checked,
                None,
            )),
            Item::Submenu { label, items } => {
                let submenu = Submenu::new(escaped(label), true);
                let mut lines = Vec::new();
                for item in items {
                    let line = self.line(item)?;
                    submenu.append(line.item(&PredefinedMenuItem::separator()))?;
                    lines.push(line);
                }
                Line::Submenu(submenu, lines)
            }
        })
    }

    fn id(&mut self, action: Option<&Action>) -> MenuId {
        let Some(action) = action else {
            return MenuId::new("info");
        };
        let id = MenuId::new(format!("{}-{}", self.menus, self.actions.len()));
        self.actions.insert(id.clone(), action.clone());
        id
    }
}

impl Line {
    fn item<'a>(&'a self, separator: &'a PredefinedMenuItem) -> &'a dyn IsMenuItem {
        match self {
            Line::Separator => separator,
            Line::Plain(item) => item,
            Line::Check(item) => item,
            Line::Submenu(submenu, _) => submenu,
        }
    }
}

/// Whether the two menus have the same lines doing the same things, whatever their texts.
fn same_lines(a: &[Item], b: &[Item]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|pair| match pair {
            (Item::Separator, Item::Separator) => true,
            (Item::Line { action: a, .. }, Item::Line { action: b, .. }) => a == b,
            (Item::Check { action: a, .. }, Item::Check { action: b, .. }) => a == b,
            (Item::Submenu { items: a, .. }, Item::Submenu { items: b, .. }) => same_lines(a, b),
            _ => false,
        })
}

/// Gives the lines the texts of `new`, which has [`same_lines`] as `old`.
fn update(lines: &[Line], old: &[Item], new: &[Item]) {
    for ((line, old), new) in lines.iter().zip(old).zip(new) {
        if old == new {
            continue;
        }
        match (line, new) {
            (Line::Plain(item), Item::Line { label, .. }) => item.set_text(escaped(label)),
            (Line::Check(item), Item::Check { label, checked, .. }) => {
                item.set_text(escaped(label));
                item.set_checked(*checked);
            }
            (Line::Submenu(submenu, lines), Item::Submenu { label, items }) => {
                submenu.set_text(escaped(label));
                if let Item::Submenu { items: old, .. } = old {
                    update(lines, old, items);
                }
            }
            _ => {}
        }
    }
}

fn icon(state: IconState) -> Result<Icon> {
    let pixels = icons::rgba(state, ICON_SIZE, INK);
    Icon::from_rgba(pixels, ICON_SIZE, ICON_SIZE).context("drawing the tray icon")
}

/// `&` marks the key that chooses a line, and `&&` is the character itself. The library does the
/// same for `_`, which Linux uses for this, so a `_` must stay as it is here.
fn escaped(label: &str) -> String {
    label.replace('&', "&&")
}

fn tooltip(text: &str) -> String {
    let text = if cfg!(target_os = "linux") {
        text.to_owned()
    } else {
        format!("syncroh: {text}")
    };
    if text.encode_utf16().count() <= MAX_TOOLTIP_UNITS || !cfg!(windows) {
        return text;
    }
    let mut units = 1;
    let mut short: String = text
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX_TOOLTIP_UNITS
        })
        .collect();
    short.push('…');
    short
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the menu library makes of these on Linux is in `nix/vm-tray.nix`.
    #[test]
    fn labels_show_their_special_characters() {
        assert_eq!(escaped("R&D_2026 && more"), "R&&D_2026 &&&& more");
    }
}
