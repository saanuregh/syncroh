// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the screens are made of.

use nsh_base::{ButtonElement, button, switch, theme};
use nsh_core::element::{ImageSrc, NavPage, Svg, Text, View};
use nsh_core::prelude::*;
use syncroh_phone::phone::Look;

/// Whether the words for iOS fit, also in a test that acts as an iPhone.
pub(crate) fn on_ios() -> bool {
    os() == nsh_core::element::Os::Ios
}

/// A colour of `theme.json` that NSH has no name for.
pub(crate) fn token(name: &'static str) -> impl Fn() -> AdaptiveColor + Copy + 'static {
    move || {
        let theme = theme();
        theme.color(name).unwrap_or(theme.foreground)
    }
}

/// A page with the system's header above it, whose content scrolls and whose buttons stay.
pub(crate) fn page(
    title: impl IntoReactive<SharedString>,
    content: impl IntoElement,
    buttons: impl IntoElement,
) -> NavPage {
    header(title).child(
        view()
            .flex_1()
            .bg(move || theme().background)
            .child(
                // A button works with the first tap, also while the keyboard is open.
                scroll()
                    .flex_1()
                    .keyboard_taps(KeyboardTaps::Handled)
                    .child(
                        view()
                            .w_full()
                            .max_w(px(640.0))
                            .self_center()
                            .px_4()
                            // The header is lower there, and has a line below it.
                            .pt(px(if on_ios() { 16.0 } else { 0.0 }))
                            .pb_4()
                            .gap_3()
                            .child(content),
                    ),
            )
            .child(
                view()
                    .w_full()
                    .max_w(px(640.0))
                    .self_center()
                    .px_4()
                    .pt_2()
                    .pb_safe_area_plus(px(8.0))
                    .gap_2()
                    .child(buttons),
            ),
    )
}

/// A page with only its header, in the app's colours.
pub(crate) fn header(title: impl IntoReactive<SharedString>) -> NavPage {
    nsh_base::nav_page().title(title).header_style_with(|s| {
        s.bg(move || theme().background)
            .text_color(move || theme().foreground)
            .tint_color(move || theme().foreground)
    })
}

/// A card.
pub(crate) fn block() -> View {
    view()
        .bg(move || theme().card)
        .rounded(px(16.0))
        .overflow_hidden()
}

/// A line of a card: something before the text, the text, and something after it.
pub(crate) fn line(
    before: Option<AnyElement>,
    title: impl IntoReactive<SharedString>,
    detail: Option<Text>,
    after: Option<AnyElement>,
) -> View {
    view()
        .flex_row()
        .items_center()
        .gap_4()
        .px_4()
        .py_3()
        .min_h(px(56.0))
        .children(before)
        .child(
            view()
                .flex_1()
                .gap(px(2.0))
                .child(body(title))
                .children(detail),
        )
        .children(after)
}

/// Makes a line a button that says `label` to a screen reader.
pub(crate) fn pressed(
    line: View,
    label: impl Fn() -> String + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    button()
        .accessibility_label(move || Some(label().into()))
        .active(|s| s.bg(move || theme().muted))
        .on_press(on_press)
        .child(line)
}

/// A line that opens something.
pub(crate) fn opening(
    title: &'static str,
    detail: impl IntoReactive<SharedString>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let line = line(None, title, Some(quiet(detail)), Some(forward()));
    pressed(line, || title.to_owned(), on_press)
}

pub(crate) fn body(value: impl IntoReactive<SharedString>) -> Text {
    text(value)
        .text_size(px(16.0))
        .line_height(px(22.0))
        .text_color(move || theme().foreground)
}

pub(crate) fn quiet(value: impl IntoReactive<SharedString>) -> Text {
    text(value)
        .text_size(px(14.0))
        .line_height(px(20.0))
        .text_color(move || theme().muted_foreground)
}

/// The title above a card.
pub(crate) fn heading(value: &'static str) -> Text {
    quiet(value)
        .font_weight(FontWeight::MEDIUM)
        .px_1()
        .pt_2()
        .pb_2()
}

/// A card that says what went wrong.
pub(crate) fn problem(value: impl IntoReactive<SharedString>) -> View {
    block().bg(token("bad-background")).p_4().child(body(value))
}

fn wide(
    label: impl IntoReactive<SharedString>,
    ink: impl Fn() -> AdaptiveColor + 'static,
) -> ButtonElement {
    button()
        .h(px(48.0))
        .items_center()
        .justify_center()
        .rounded(px(24.0))
        .px_5()
        .active(|s| s.opacity(0.7))
        .disabled_style(|s| s.opacity(0.4))
        .child(
            text(label)
                .text_size(px(15.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(ink),
        )
}

pub(crate) fn main_button(label: impl IntoReactive<SharedString>) -> ButtonElement {
    wide(label, || theme().primary_foreground).bg(move || theme().primary)
}

pub(crate) fn outline_button(label: impl IntoReactive<SharedString>) -> ButtonElement {
    wide(label, || theme().primary)
        .border_1()
        .border_color(move || theme().border)
}

pub(crate) fn text_button(label: impl IntoReactive<SharedString>) -> ButtonElement {
    wide(label, || theme().primary)
}

/// A button for something that cannot be undone here.
pub(crate) fn danger_button(label: impl IntoReactive<SharedString>) -> ButtonElement {
    wide(label, token("bad"))
        .border_1()
        .border_color(move || theme().border)
}

/// A line that switches something on and off.
pub(crate) fn switch_line(
    title: &'static str,
    detail: Option<&'static str>,
    on: impl Fn() -> bool + Copy + 'static,
    enabled: impl Fn() -> bool + Copy + 'static,
    change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    switch()
        .accessibility_label(title)
        .checked(on)
        .disabled(move || !enabled())
        .on_change(move |next: &bool| change(*next))
        .flex_row_reverse()
        .items_center()
        .gap_4()
        .px_4()
        .py_3()
        .min_h(px(56.0))
        .disabled_style(|s| s.opacity(0.5))
        .track_style(|s| {
            s.w(px(48.0))
                .p(px(3.0))
                .rounded_full()
                .bg(move || theme().input)
                .transition_colors()
                .checked(|s| s.bg(move || theme().primary))
        })
        .thumb_style(|s| {
            s.size(px(22.0))
                .rounded_full()
                .bg(move || theme().card)
                .transition_transform()
                .checked(|s| s.translate_x(px(20.0)))
        })
        .child(
            view()
                .flex_1()
                .gap(px(2.0))
                .child(body(title))
                .children(detail.map(quiet)),
        )
}

const fn drawing(look: Look) -> &'static str {
    match look {
        Look::Synced => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2A6 6 0 1 1 7.99 2ZM5.2 8.2L7.2 10.2L10.9 6"/></svg>"#
        }
        Look::Syncing => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="10 10 108 108" fill="none" stroke="currentColor" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"><g id="a"><path d="M37 60A27 27 0 0 1 81 43"/><path fill="currentColor" stroke-width="4" d="M71 58H94V35Z"/></g><g transform="rotate(180 64 64)"><path d="M37 60A27 27 0 0 1 81 43"/><path fill="currentColor" stroke-width="4" d="M71 58H94V35Z"/></g></svg>"#
        }
        Look::Paused => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="3.4"><path d="M5 4V12M11 4V12"/></svg>"#
        }
        Look::Off => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M8 2A6 6 0 1 1 7.99 2ZM3.8 12.2L12.2 3.8"/></svg>"#
        }
        Look::NeedsYou => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="currentColor" fill-rule="evenodd"><path d="M8 1.6L15.2 14.4H0.8ZM7.1 6V10H8.9V6ZM7.1 11.1V12.9H8.9V11.1Z"/></svg>"#
        }
        Look::Broken => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="currentColor" fill-rule="evenodd"><path d="M8 1A7 7 0 1 1 7.99 1ZM8 6.7L5.9 4.6L4.6 5.9L6.7 8L4.6 10.1L5.9 11.4L8 9.3L10.1 11.4L11.4 10.1L9.3 8L11.4 5.9L10.1 4.6Z"/></svg>"#
        }
    }
}

const SETTINGS: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7H13M19 7H20M4 17H5M11 17H20M16 4.5A2.5 2.5 0 1 1 15.99 4.5ZM8 14.5A2.5 2.5 0 1 1 7.99 14.5Z"/></svg>"#;
const FORWARD: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 5L16 12L9 19"/></svg>"#;

fn icon(source: impl IntoReactive<ImageSrc>, size: f32) -> Svg {
    svg(source).size(px(size)).flex_none()
}

/// A state's icon in its colour.
pub(crate) fn state_icon(look: impl Fn() -> Look + Copy + 'static, size: f32) -> Svg {
    icon(move || ImageSrc::svg_markup(drawing(look())), size).text_color(move || {
        let color = match look() {
            Look::Synced => "good",
            Look::Syncing => "primary",
            Look::Paused | Look::Off => "muted-foreground",
            Look::NeedsYou => "warn",
            Look::Broken => "bad",
        };
        token(color)()
    })
}

pub(crate) fn settings_icon() -> Svg {
    icon(ImageSrc::svg_markup(SETTINGS), 24.0).text_color(move || theme().foreground)
}

/// Says that a line opens something.
pub(crate) fn forward() -> AnyElement {
    icon(ImageSrc::svg_markup(FORWARD), 20.0)
        .text_color(move || theme().muted_foreground)
        .into_element()
}
