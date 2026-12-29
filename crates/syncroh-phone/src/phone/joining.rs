// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Joining a cluster, which goes on when the screen is turned or left.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;

use crate::app::JoinStep;
use crate::error::AppError;
use crate::phone::{Phone, capitalized};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinState {
    /// Nothing under way; the text says why the last try failed.
    Idle(Option<String>),
    Working,
    /// The user compares `root` with the screen of the device that made the invite.
    Confirm {
        root: String,
        inviter: String,
    },
}

pub(super) struct Joining(watch::Sender<JoinState>);

impl Default for Joining {
    fn default() -> Joining {
        Joining(watch::Sender::new(JoinState::Idle(None)))
    }
}

impl Joining {
    pub(super) fn watch(&self) -> watch::Receiver<JoinState> {
        self.0.subscribe()
    }

    /// The engine has stopped, which knows what the user should confirm.
    pub(super) fn forget_unconfirmed(&self) {
        self.0.send_if_modified(|state| {
            let waits = matches!(state, JoinState::Confirm { .. });
            if waits {
                let why = "Joining ended because syncroh was closed. Try again.";
                *state = JoinState::Idle(Some(why.to_owned()));
            }
            waits
        });
    }
}

impl Phone {
    /// Joins with an invite's link or its words; see [`Phone::joining`] for how it goes.
    pub fn join(self: &Arc<Self>, link_or_words: String) {
        let phone = self.clone();
        self.take_step(async move {
            let invite = link_or_words.trim().to_owned();
            phone
                .with_engine(|app| async move { app.join(invite).await })
                .await
        });
    }

    /// Goes on after [`JoinState::Confirm`], once the user compared the root.
    pub fn confirm_join(self: &Arc<Self>, root: String) {
        let phone = self.clone();
        self.take_step(async move {
            phone
                .with_engine(|app| async move { app.confirm_root(root).await })
                .await
        });
    }

    /// Gives up after [`JoinState::Confirm`].
    pub fn cancel_join(&self) {
        self.joining.0.send_replace(JoinState::Idle(None));
    }

    fn take_step(
        self: &Arc<Self>,
        step: impl Future<Output = Result<JoinStep, AppError>> + Send + 'static,
    ) {
        let started = self.joining.0.send_if_modified(|state| {
            let idle = *state != JoinState::Working;
            *state = JoinState::Working;
            idle
        });
        if !started {
            return;
        }
        let phone = self.clone();
        self.spawn(async move {
            let next = match step.await {
                Ok(JoinStep::Joined { .. }) => JoinState::Idle(None),
                Ok(JoinStep::ConfirmRoot { root, inviter }) => JoinState::Confirm { root, inviter },
                Err(error) => JoinState::Idle(Some(capitalized(&error.to_string()))),
            };
            phone.joining.0.send_replace(next);
        });
    }
}
