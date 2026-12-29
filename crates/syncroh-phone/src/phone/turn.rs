// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The time a system gives the app, where it stops the app's threads outside of it, as iOS does.
//! It ends an app that still locks a file then, so the engine stops before the time is over.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;
use tracing::info;

use crate::phone::{EngineState, JoinState, Phone, Wish};

pub(super) const SUSPENDED: &str = "Syncs while syncroh is open";

/// How soon after a start the system tells about the network.
const NETWORK_KNOWN: Duration = Duration::from_secs(3);

/// Time in which the engine may run: see [`Phone::turn`].
pub struct Turn(Arc<Phone>);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.turns.send_modify(|turns| *turns -= 1);
    }
}

impl Phone {
    /// Lets the engine run until the answer is dropped, if nothing else speaks against it. Only a
    /// system that suspends the app needs it: see [`System::suspends`](crate::phone::System).
    #[must_use = "the engine runs only as long as this is kept"]
    pub fn turn(self: &Arc<Self>) -> Turn {
        self.turns.send_modify(|turns| *turns += 1);
        Turn(self.clone())
    }

    /// Syncs once, if the user lets the app do that in the background and the phone's conditions
    /// allow it, lets what they started come to its end, and ends `turn`: when that is done, or
    /// already when `over` is. Afterwards the
    /// engine has released every file, or runs in another turn. Whether it synced.
    pub async fn sync_and_end(
        self: &Arc<Self>,
        turn: Turn,
        over: impl Future<Output = ()>,
    ) -> bool {
        let work = async { tokio::join!(self.sync_in_background(), self.asked_for_is_done()) };
        let synced = tokio::select! {
            (synced, ()) = work => synced,
            () = over => false,
        };
        self.end(turn).await;
        synced
    }

    /// Waits for what the user started and for a join they still have to confirm, which only the
    /// running engine knows.
    async fn asked_for_is_done(&self) {
        let mut needs = self.needs.subscribe();
        let mut joining = self.joining.watch();
        loop {
            let _ = needs.wait_for(|needs| *needs == 0).await;
            let _ = joining
                .wait_for(|state| !matches!(state, JoinState::Confirm { .. }))
                .await;
            if *needs.borrow_and_update() == 0 {
                return;
            }
        }
    }

    async fn sync_in_background(&self) -> bool {
        if !self.settings.watch().borrow().background() {
            return false;
        }
        // An app that the system just started learns of its network a little later.
        let mut conditions = self.system.conditions();
        let allowed = async {
            while !matches!(self.wish(), Wish::Run { .. }) {
                if conditions.changed().await.is_err() {
                    return;
                }
            }
        };
        if timeout(NETWORK_KNOWN, allowed).await.is_err() {
            return false;
        }
        let mut engine = self.engine.subscribe();
        let state = engine
            .wait_for(|now| matches!(now, EngineState::Running(_) | EngineState::Failed(_)))
            .await
            .map(|now| now.clone());
        let Ok(EngineState::Running(app)) = state else {
            return false;
        };
        match app.sync_once().await {
            Ok(()) => true,
            Err(error) => {
                info!(%error, "did not sync in the background");
                false
            }
        }
    }

    /// Ends `turn` and waits until the engine has released every file, or runs in another turn.
    pub async fn end(&self, turn: Turn) {
        drop(turn);
        let mut turns = self.turns.subscribe();
        let mut engine = self.engine.subscribe();
        let mut released = self.released.subscribe();
        let stopped = async {
            let _ = engine
                .wait_for(|now| matches!(now, EngineState::Waiting(SUSPENDED)))
                .await;
            let _ = released.wait_for(|released| *released).await;
        };
        tokio::select! {
            () = stopped => {}
            _ = turns.wait_for(|turns| *turns > 0) => {}
        }
    }
}
