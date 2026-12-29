// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Joining the user's other devices with an invite made on one of them.

use std::sync::Arc;

use nsh_base::{input, progress, theme};
use nsh_core::element::{AutoCapitalize, AutoFill, NavPage, View};
use nsh_core::prelude::*;
use syncroh_phone::phone::{JoinState, Phone};

use crate::parts::{
    block, body, main_button, on_ios, outline_button, page, problem, quiet, text_button,
};
use crate::platform::{Permission, allow, never_fill_in};
use crate::screens::SCANNER;

const LINK_START: &str = "syncroh://";
const WORD_COUNT: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Choose,
    Scan,
    Words,
}

pub(crate) fn screen(
    phone: &'static Arc<Phone>,
    joining: Signal<JoinState>,
    engine_problem: impl Fn() -> Option<String> + Copy + 'static,
) -> NavPage {
    let confirming = computed(move || matches!(joining.get(), JoinState::Confirm { .. }));
    let way = signal(Way::Choose);
    let content = view()
        .gap_3()
        .child(when(
            move || confirming.get(),
            move || confirm_content(joining),
        ))
        .child(when(
            move || !confirming.get(),
            move || choose(phone, joining, way, engine_problem),
        ));
    let title = move || {
        if confirming.get() {
            "Is it your cluster?"
        } else {
            "Join your devices"
        }
    };
    page(
        title,
        content,
        view().child(when(
            move || confirming.get(),
            move || confirm_buttons(phone, joining),
        )),
    )
    .pop_on_back(move || way.get() == Way::Choose && !confirming.get())
    .on_back_press(move || {
        if confirming.get_untracked() {
            phone.cancel_join();
        }
        way.set(Way::Choose);
    })
}

fn choose(
    phone: &'static Arc<Phone>,
    joining: Signal<JoinState>,
    way: Signal<Way>,
    engine_problem: impl Fn() -> Option<String> + Copy + 'static,
) -> View {
    // Kept in memory only: the words let a device into the cluster.
    let words = signal(String::new());
    let said = signal(None::<String>);
    let working = computed(move || joining.get() == JoinState::Working);
    let join = move |invite: String| {
        dismiss_keyboard();
        said.set(None);
        // The words stay, in case one of them is wrong.
        if way.get_untracked() == Way::Scan {
            way.set(Way::Choose);
        }
        phone.join(invite);
    };
    let paste = move || {
        spawn(async move {
            let link = clipboard_text().await.trim().to_owned();
            if link.starts_with(LINK_START) {
                // It lets a device into the cluster, so it does not stay there.
                let _ = set_clipboard_text("").await;
                join(link);
            } else {
                said.set(Some(format!(
                    "Copy the invite link first; it starts with {LINK_START}"
                )));
            }
        });
    };
    let scan = move || {
        spawn(async move {
            if allow(Permission::Camera).await {
                said.set(None);
                way.set(Way::Scan);
            } else {
                said.set(Some(
                    "Without the camera, paste the link or type the words.".to_owned(),
                ));
            }
        });
    };
    let failed = computed(move || {
        let from_join = match joining.get() {
            JoinState::Idle(why) => why,
            _ => return None,
        };
        said.get().or_else(engine_problem).or(from_join)
    });
    view()
        .gap_3()
        .child(when(move || way.get() == Way::Choose, explanation))
        .child(when(
            move || way.get() == Way::Scan,
            move || scanner(way, said, join),
        ))
        .child(when(
            move || way.get() == Way::Words,
            move || typed(words, working, join),
        ))
        .child(when(move || working.get(), in_progress))
        .child(when(
            move || failed.with(Option::is_some),
            move || problem(move || failed.get().unwrap_or_default()),
        ))
        .child(when(
            move || way.get() == Way::Choose,
            move || {
                main_button("Scan the code")
                    .disabled(working)
                    .on_press(scan)
            },
        ))
        .child(when(
            move || way.get() != Way::Words,
            move || {
                outline_button("Paste the link")
                    .disabled(working)
                    .on_press(paste)
            },
        ))
        .child(when(
            move || way.get() != Way::Words,
            move || {
                text_button(format!("Type the {WORD_COUNT} words"))
                    .disabled(working)
                    .on_press(move || way.set(Way::Words))
            },
        ))
}

fn explanation() -> View {
    let step = |number: &'static str, words: String| {
        view()
            .flex_row()
            .gap_4()
            .p_4()
            .child(
                // On iOS the digits differ in width, and the words would not line up.
                text(number)
                    .min_w(px(14.0))
                    .text_size(px(22.0))
                    .text_color(move || theme().primary),
            )
            .child(body(words).flex_1())
    };
    view()
        .gap_3()
        .child(
            block()
                .child(step(
                    "1",
                    "On a computer in your cluster, open syncroh and choose “Invite a device”, or \
                     run “syncroh device invite phone”."
                        .to_owned(),
                ))
                .child(step(
                    "2",
                    format!(
                        "Scan the code it shows, paste its link, or type its {WORD_COUNT} words."
                    ),
                )),
        )
        .child(
            quiet(
                "No cluster yet? Create one on a computer with “syncroh init”. It shows recovery \
                 words to keep on paper.",
            )
            .px_1(),
        )
}

fn scanner(
    way: Signal<Way>,
    said: Signal<Option<String>>,
    join: impl Fn(String) + Copy + 'static,
) -> View {
    // One invite is joined once, however often the camera sees it.
    let done = stored(false);
    view()
        .gap_3()
        .child(
            native(SCANNER)
                .test_id("camera")
                .w_full()
                .aspect_ratio(1.0)
                .rounded(px(16.0))
                .overflow_hidden()
                .on_native_event(move |event: &NativeEvent| {
                    let text = event.data.as_str().unwrap_or_default();
                    match &*event.name {
                        "code" if text.starts_with(LINK_START) && !done.replace(true) => {
                            join(text.to_owned());
                        }
                        "problem" => {
                            said.set(Some(format!("The camera does not work: {text}")));
                            way.set(Way::Choose);
                        }
                        _ => {}
                    }
                }),
        )
        .child(quiet("Point the camera at the code on the other device.").px_1())
}

fn typed(
    words: Signal<String>,
    working: Memo<bool>,
    join: impl Fn(String) + Copy + 'static,
) -> View {
    never_fill_in();
    let count = computed(move || words.with(|words| words.split_whitespace().count()));
    // Some paste the link here.
    let complete = computed(move || {
        count.get() == WORD_COUNT || words.with(|words| words.trim().starts_with(LINK_START))
    });
    let label = move || {
        if complete.get() {
            "Join".to_owned()
        } else {
            format!("{} of {WORD_COUNT} words", count.get())
        }
    };
    view()
        .gap_3()
        .child(quiet(format!("The {WORD_COUNT} words of the invite")).px_1())
        .child(
            input()
                .label(format!("The {WORD_COUNT} words of the invite"))
                .multiline(true)
                .min_h(px(110.0))
                .p_4()
                .rounded(px(12.0))
                .border_1()
                .border_color(move || theme().input)
                .text_size(px(16.0))
                .text_color(move || theme().foreground)
                .auto_capitalize(AutoCapitalize::None)
                .auto_correct(false)
                // Shown, but typed like a password: keyboards do not learn it. `never_fill_in`
                // keeps password managers away.
                .auto_fill(if on_ios() {
                    // There it offers the user's passwords, and learns nothing anyway.
                    AutoFill::Off
                } else {
                    AutoFill::Password
                })
                .value(move || words.get())
                .on_change(move |value: &str| words.set(value.to_owned())),
        )
        .child(
            main_button(label)
                .disabled(move || !complete.get() || working.get())
                .on_press(move || {
                    let typed: Vec<String> = words
                        .get_untracked()
                        .split_whitespace()
                        .map(str::to_owned)
                        .collect();
                    join(typed.join(" "));
                }),
        )
}

fn in_progress() -> View {
    block()
        .p_4()
        .gap_3()
        .child(body("Joining. This can take half a minute."))
        .child(
            progress()
                .accessibility_label("Joining")
                .track_style(|s| {
                    s.h(px(4.0))
                        .rounded_full()
                        .overflow_hidden()
                        .bg(move || theme().muted)
                })
                .indicator_style(|s| s.h_full().rounded_full().bg(move || theme().primary)),
        )
}

fn confirm_content(joining: Signal<JoinState>) -> View {
    let asked = move |read: fn(&str, &str) -> String| {
        joining.with(|state| match state {
            JoinState::Confirm { root, inviter } => read(root, inviter),
            _ => String::new(),
        })
    };
    view()
        .gap_3()
        .child(body(format!(
            "Compare this with the root that the inviting device shows below its {WORD_COUNT} words."
        )))
        .child(block().p_4().child(
            body(move || asked(|root, _| grouped(root))).font_family("monospace"),
        ))
        .child(quiet(move || {
            asked(|_, inviter| format!("The device that invites calls itself {inviter}."))
        }))
}

fn confirm_buttons(phone: &'static Arc<Phone>, joining: Signal<JoinState>) -> View {
    view()
        .gap_2()
        .child(main_button("They are the same").on_press(move || {
            if let JoinState::Confirm { root, .. } = joining.get_untracked() {
                phone.confirm_join(root);
            }
        }))
        .child(text_button("They differ: do not join").on_press(move || phone.cancel_join()))
}

/// A fingerprint in groups of four, which are easier to compare.
fn grouped(fingerprint: &str) -> String {
    let digits: Vec<char> = fingerprint.trim_start_matches("sha384:").chars().collect();
    let groups: Vec<String> = digits.chunks(4).map(|four| four.iter().collect()).collect();
    groups.join(" ")
}
