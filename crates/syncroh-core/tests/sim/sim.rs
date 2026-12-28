// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The seeded scheduler: nodes, each a planner over a fake folder, joined by a fake network
//! that reorders, drops, duplicates and partitions. One seed drives every choice and the
//! clock.

use std::collections::BTreeMap;

use crate::fs::{FakeFs, FsMode};
use crate::net::{Message, Pull};
use crate::planner_support::*;
pub use crate::sched::{Faults, Rng};
use crate::spec::SpecSettings;
use syncroh_core::planner::BlockRequest;

pub struct NodeSetup {
    pub name: &'static str,
    pub key: Arc<SigningKey>,
    pub mode: FsMode,
}

pub struct Node {
    pub name: &'static str,
    pub key: Arc<SigningKey>,
    pub planner: Planner,
    pub fs: FakeFs,
    /// Bumped on restart; work queued by an earlier run of the node is lost.
    pub incarnation: u32,
    /// Every batch this node holds, its own and received, which it serves to any peer.
    pub store: Vec<SignedBatch>,
    pub reports: Vec<StatusEvent>,
    /// Why the folder is paused, until the user resumes it.
    pub paused: Option<PauseReason>,
    /// Block fetches waiting for a reachable source.
    pub parked_fetches: Vec<BlockRequest>,
    /// The highest version seen per path, to check vectors never regress.
    pub seen_versions: BTreeMap<NfcPath, VersionVector>,
    /// The highest next sequence seen per author and epoch, to check progress never regresses.
    pub seen_progress: BTreeMap<(Fingerprint, u64), u64>,
    /// The highest acknowledged next sequence per own epoch, author and epoch, to check
    /// acknowledgements never regress within an epoch.
    pub seen_committed: BTreeMap<(u64, Fingerprint, u64), u64>,
    /// The state the driver stored before executing the node's last `SendBatch`, as the
    /// planner's contract requires; a crash may lose everything after it.
    pub saved: Option<PlannerState>,
    /// The spec this node runs, an index into [`Sim::specs`].
    pub spec_version: usize,
    /// The delete guard paused this node's folder and its user has not confirmed yet; no
    /// delete may go out meanwhile, across restarts too.
    pub guard_hold: bool,
    /// Author, epoch and sequence of every record in a batch this node refused as
    /// unauthorized; a spec change may rewind the author's progress to one of them.
    pub refused: BTreeSet<(Fingerprint, u64, u64)>,
    /// Paths whose deletes an override left to the delete guard, so what confirming it
    /// publishes there is the override's.
    pub override_held: BTreeSet<NfcPath>,
}

#[derive(Clone, Debug)]
pub(crate) enum Work {
    Event {
        node: usize,
        incarnation: u32,
        event: Event,
    },
    Disk {
        node: usize,
        incarnation: u32,
        command: Command,
    },
    Fetch {
        node: usize,
        incarnation: u32,
        request: BlockRequest,
    },
    Scan {
        node: usize,
        incarnation: u32,
        scope: ScanScope,
    },
    Net {
        from: usize,
        to: usize,
        message: Message,
    },
    /// The node learns spec `version` from the membership log.
    Spec { node: usize, version: usize },
}

pub struct Sim {
    pub rng: Rng,
    pub now: Duration,
    pub world: World,
    /// The newest spec.
    pub spec: EffectiveSpec,
    /// Every spec so far, oldest first; each node runs one of them.
    pub specs: Vec<EffectiveSpec>,
    /// What the newest spec restricts.
    pub(crate) spec_settings: SpecSettings,
    /// Authors whose write access a spec took away, for every path (`true`) or only for
    /// paths starting with `d`; their content may lose without a copy (decision 50).
    pub lost_write: Vec<(DeviceShort, bool)>,
    pub guard: GuardSettings,
    pub faults: Faults,
    pub nodes: Vec<Node>,
    pub(crate) queue: Vec<Work>,
    pub(crate) cut: BTreeSet<(usize, usize)>,
    pub(crate) pulls: BTreeMap<u64, Pull>,
    pub(crate) next_pull: u64,
    /// Every record any node sent, in send order.
    pub published: Vec<FileRecord>,
    /// The exec bits published, in send order; see [`crate::exec_bits`].
    pub(crate) exec_bits: Vec<crate::exec_bits::ExecBit>,
    /// The records overrides published (M2 decision 20), deletes the guard held included.
    pub overrides: Vec<FileRecord>,
    /// Invariant breaks seen while running, such as a vector that went backwards.
    pub violations: Vec<String>,
    pub steps: u64,
    /// Prints every event and its commands, for reading a failing run.
    pub trace: bool,
    pub history: crate::history::History,
}

pub fn content_hash(id: u16) -> [u8; 32] {
    let mut hash = [0xC5; 32];
    hash[..2].copy_from_slice(&id.to_be_bytes());
    hash
}

pub fn content_size(id: u16) -> u64 {
    100 + u64::from(id)
}

impl Sim {
    pub fn new(seed: u64, guard: GuardSettings, faults: Faults, setups: Vec<NodeSetup>) -> Sim {
        let world = World::new();
        let spec = world.spec(Vec::new());
        let mut sim = Sim {
            rng: Rng::new(seed),
            now: at(0),
            spec_settings: SpecSettings::base(&world),
            specs: vec![spec.clone()],
            lost_write: Vec::new(),
            world,
            spec,
            guard,
            faults,
            nodes: Vec::new(),
            queue: Vec::new(),
            cut: BTreeSet::new(),
            pulls: BTreeMap::new(),
            next_pull: 1,
            published: Vec::new(),
            exec_bits: Vec::new(),
            overrides: Vec::new(),
            violations: Vec::new(),
            steps: 0,
            trace: std::env::var_os("SIM_TRACE").is_some(),
            history: Default::default(),
        };
        for setup in setups {
            let fs = FakeFs::new(setup.mode);
            let planner = Planner::new(sim.config(&fs, 1), setup.key.clone(), &sim.spec);
            sim.nodes.push(Node {
                name: setup.name,
                key: setup.key,
                planner,
                fs,
                incarnation: 0,
                store: Vec::new(),
                reports: Vec::new(),
                paused: None,
                parked_fetches: Vec::new(),
                seen_versions: BTreeMap::new(),
                seen_progress: BTreeMap::new(),
                seen_committed: BTreeMap::new(),
                saved: None,
                spec_version: 0,
                guard_hold: false,
                refused: BTreeSet::new(),
                override_held: BTreeSet::new(),
            });
        }
        for node in 0..sim.nodes.len() {
            sim.queue_scan(node, ScanScope::Full);
        }
        sim
    }

    /// A fault-free simulation, for the bug scenarios.
    pub fn strict(seed: u64, nodes: Vec<NodeSetup>) -> Sim {
        Sim::new(seed, GuardSettings::default(), Faults::NONE, nodes)
    }

    pub(crate) fn config(&self, fs: &FakeFs, epoch: u64) -> PlannerConfig {
        PlannerConfig {
            epoch,
            target: fs.target(),
            guard: self.guard,
            compact_min_records: 0,
            ..self.world.config()
        }
    }

    pub fn now_ns(&self) -> i64 {
        i64::try_from(self.now.as_nanos()).unwrap()
    }

    pub fn advance(&mut self, max_ms: u64) {
        let ms = 1 + self.rng.below(max_ms);
        self.now += Duration::from_millis(ms);
    }

    pub fn queue_scan(&mut self, node: usize, scope: ScanScope) {
        let incarnation = self.nodes[node].incarnation;
        self.queue.push(Work::Scan {
            node,
            incarnation,
            scope,
        });
    }

    /// Runs one piece of queued work, chosen at random, after waking the planners whose time
    /// came. With nothing queued, the clock moves to the next planner wake (M3 decision 22);
    /// false when there is none either.
    pub fn step(&mut self) -> bool {
        if self.queue.is_empty() {
            let Some(next) = self.nodes.iter().filter_map(|n| n.planner.wake_at()).min() else {
                return false;
            };
            self.steps += 1;
            self.now = self.now.max(next);
            self.wake_due();
            return true;
        }
        self.steps += 1;
        self.advance(400);
        self.wake_due();
        let index = usize::try_from(self.rng.below(self.queue.len() as u64)).unwrap();
        let work = self.queue.swap_remove(index);
        self.run(work);
        true
    }

    /// Sends [`Event::Tick`] to every planner whose wake time has come, as the node's timer.
    fn wake_due(&mut self) {
        for node in 0..self.nodes.len() {
            if self.nodes[node]
                .planner
                .wake_at()
                .is_some_and(|at| at <= self.now)
            {
                self.handle(node, Event::Tick);
            }
        }
    }

    pub fn run_steps(&mut self, count: u64) {
        for _ in 0..count {
            if !self.step() {
                break;
            }
        }
    }

    /// Runs queued work until none is left, keeping partitions; parked fetches stay parked.
    pub fn settle(&mut self) {
        let mut budget = 50_000;
        while self.step() {
            budget -= 1;
            assert!(budget > 0, "work never ran out");
        }
    }

    pub(crate) fn current(&self, node: usize, incarnation: u32) -> bool {
        self.nodes[node].incarnation == incarnation
    }

    fn run(&mut self, work: Work) {
        match work {
            Work::Event {
                node,
                incarnation,
                event,
            } => {
                if self.current(node, incarnation) {
                    self.handle(node, event);
                }
            }
            Work::Disk {
                node,
                incarnation,
                command,
            } => {
                if self.current(node, incarnation) {
                    self.execute(node, command);
                }
            }
            Work::Fetch {
                node,
                incarnation,
                request,
            } => {
                if self.current(node, incarnation) {
                    self.fetch(node, request);
                }
            }
            Work::Scan {
                node,
                incarnation,
                scope,
            } => {
                if self.current(node, incarnation) {
                    self.scan(node, scope);
                }
            }
            Work::Net { from, to, message } => self.deliver(from, to, message),
            Work::Spec { node, version } => self.deliver_spec(node, version),
        }
    }

    pub(crate) fn queue_event(&mut self, node: usize, event: Event) {
        let incarnation = self.nodes[node].incarnation;
        self.queue.push(Work::Event {
            node,
            incarnation,
            event,
        });
    }

    /// Hands `event` to the node's planner, checks the vectors, and routes the commands.
    /// Returns whether the planner rejected a batch.
    pub fn handle(&mut self, node: usize, event: Event) -> bool {
        let now = self.now;
        let traced = self.trace.then(|| format!("{event:?}"));
        let spec_change = matches!(event, Event::SpecChanged(_));
        let batch = match &event {
            Event::RemoteBatch(batch) => Some((batch.author, batch.epoch, batch.records.clone())),
            _ => None,
        };
        // The paths an override covers: what the send-only node held out of sync before it,
        // or the deletes it left to the guard.
        let overriding = matches!(event, Event::Override);
        let override_paths: BTreeSet<NfcPath> = if overriding {
            self.nodes[node].planner.out_of_sync().cloned().collect()
        } else if matches!(event, Event::GuardConfirmed) {
            std::mem::take(&mut self.nodes[node].override_held)
        } else {
            BTreeSet::new()
        };
        if matches!(event, Event::GuardRejected) {
            self.nodes[node].override_held.clear();
        }
        let commands = self.nodes[node].planner.handle(now, event);
        self.overrides.extend(
            commands
                .iter()
                .filter_map(|command| match command {
                    Command::SendBatch(batch) => Some(batch.records.iter()),
                    _ => None,
                })
                .flatten()
                .filter(|record| override_paths.contains(&record.path))
                .cloned(),
        );
        if overriding {
            let held: BTreeSet<NfcPath> = self.nodes[node]
                .planner
                .held_deletes()
                .filter(|path| override_paths.contains(*path))
                .cloned()
                .collect();
            self.nodes[node].override_held = held;
        }
        if let Some(event) = traced {
            println!("[{}] {} <- {event}", self.steps, self.nodes[node].name);
            for command in &commands {
                println!("    -> {command:?}");
            }
        }
        let rejected = commands
            .iter()
            .any(|command| matches!(command, Command::Report(StatusEvent::BatchRejected { .. })));
        let unauthorized = commands.iter().any(|command| {
            matches!(
                command,
                Command::Report(StatusEvent::BatchRejected {
                    reason: RejectReason::Unauthorized { .. },
                    ..
                })
            )
        });
        if let Some((author, epoch, records)) = batch
            && unauthorized
        {
            let refused = &mut self.nodes[node].refused;
            refused.extend(
                records
                    .iter()
                    .map(|record| (author, epoch, record.sequence)),
            );
        }
        self.check_monotonic(node, spec_change);
        self.track_tombstones(node);
        // The planner lifts a guard pause by itself once a scan finds every held file back,
        // as the node mirrors it.
        let entry = &mut self.nodes[node];
        if entry.guard_hold && entry.planner.delete_guard_paused().is_none() {
            entry.guard_hold = false;
            if matches!(entry.paused, Some(PauseReason::DeleteGuard(_))) {
                entry.paused = None;
            }
        }
        self.route(node, commands);
        rejected
    }

    pub(crate) fn route(&mut self, node: usize, commands: Vec<Command>) {
        let incarnation = self.nodes[node].incarnation;
        for command in commands {
            self.check_guard_hold(node, &command);
            match command {
                Command::Replace(_) | Command::MoveToTrash(_) | Command::SetMetadata(_) => {
                    self.queue.push(Work::Disk {
                        node,
                        incarnation,
                        command,
                    });
                }
                Command::RequestBlocks(request) => self.queue.push(Work::Fetch {
                    node,
                    incarnation,
                    request,
                }),
                Command::CancelFetch { content } => self.cancel_fetch(node, content),
                Command::Rescan(scope) => self.queue_scan(node, scope),
                Command::SendBatch(batch) => {
                    self.nodes[node].saved = Some(self.nodes[node].planner.state());
                    self.send(node, batch);
                }
                Command::RequestBatches(request) => self.start_pull(node, request),
                Command::PauseFolder(reason) => {
                    self.nodes[node].paused = Some(reason);
                    if matches!(reason, PauseReason::DeleteGuard(_)) {
                        self.nodes[node].guard_hold = true;
                    }
                }
                // The epoch is part of the planner state the sim saves.
                Command::RaiseEpoch { .. } => {}
                Command::Report(event) => self.nodes[node].reports.push(event),
            }
        }
    }

    fn execute(&mut self, node: usize, command: Command) {
        let now_ns = self.now_ns();
        let fs = &mut self.nodes[node].fs;
        let (path, done) = match &command {
            Command::Replace(plan) => (plan.record.path.clone(), fs.replace(plan, now_ns)),
            Command::MoveToTrash(plan) => (plan.path.clone(), fs.move_to_trash(plan, now_ns)),
            Command::SetMetadata(plan) => (plan.path.clone(), fs.set_metadata(plan)),
            _ => unreachable!("only disk commands are queued as disk work"),
        };
        let event = if done {
            Event::Applied { path }
        } else {
            Event::ApplyFailed { path }
        };
        self.queue_event(node, event);
    }

    pub(crate) fn scan(&mut self, node: usize, scope: ScanScope) {
        let mut found = self.nodes[node].fs.scan(&scope);
        let mut busy = Vec::new();
        for file in &mut found {
            if file.kind == Kind::File && self.rng.chance(self.faults.unhashed) {
                file.content = None;
                busy.push(file.path.clone());
            }
        }
        if !busy.is_empty() {
            self.queue_scan(node, ScanScope::Paths(busy));
        }
        let unknown = self.nodes[node].fs.unknown(&scope);
        self.handle(
            node,
            Event::Scanned(ScanResult {
                scope,
                found,
                unknown,
                started: None,
            }),
        );
    }

    /// The user resumes every folder the delete guard paused.
    pub fn confirm_guards(&mut self) {
        for node in 0..self.nodes.len() {
            if matches!(self.nodes[node].paused, Some(PauseReason::DeleteGuard(_))) {
                self.nodes[node].paused = None;
                self.nodes[node].guard_hold = false;
                self.handle(node, Event::GuardConfirmed);
            }
        }
    }

    /// Heals the network, turns faults off and runs until nothing changes: every node
    /// rescans and asks its peers each round, and a fetch of content no node serves fails. Returns
    /// false if the cluster never went quiet.
    pub fn drain(&mut self) -> bool {
        self.faults = Faults::NONE;
        let mut previous = None;
        let mut stable = 0;
        for _ in 0..40 {
            self.heal();
            let mut budget = 50_000;
            while self.step() {
                budget -= 1;
                if budget == 0 {
                    return false;
                }
            }
            self.confirm_guards();
            self.exchange_acks();
            for node in 0..self.nodes.len() {
                for request in std::mem::take(&mut self.nodes[node].parked_fetches) {
                    if self.nodes.iter().any(|peer| peer.serves(&request.content)) {
                        self.nodes[node].parked_fetches.push(request);
                    } else {
                        self.queue_event(node, Event::ApplyFailed { path: request.path });
                    }
                }
                self.queue_scan(node, ScanScope::Full);
            }
            while self.step() {
                budget -= 1;
                if budget == 0 {
                    return false;
                }
            }
            let snapshot = self.snapshot();
            if previous.as_ref() == Some(&snapshot) {
                stable += 1;
                if stable >= 2 {
                    return true;
                }
            } else {
                stable = 0;
            }
            previous = Some(snapshot);
            self.advance(5_000);
        }
        false
    }

    fn snapshot(&self) -> Vec<(PlannerState, FakeFs)> {
        self.nodes
            .iter()
            .map(|node| (node.planner.state(), node.fs.clone()))
            .collect()
    }

    pub fn node(&self, name: &str) -> usize {
        self.nodes
            .iter()
            .position(|node| node.name == name)
            .unwrap()
    }
}

impl Node {
    pub fn planner_me(&self) -> Fingerprint {
        self.key.public().fingerprint()
    }

    /// Whether this node would serve `content`, as a real node does: from a path its index
    /// lists with that content, where the file still holds it.
    pub fn serves(&self, content: &[u8; 32]) -> bool {
        self.planner.content_paths().any(|(listed, path)| {
            listed == *content
                && matches!(self.fs.file(path.as_str()),
                    Some(crate::fs::Node::File { content: held, .. }) if held == content)
        })
    }
}
