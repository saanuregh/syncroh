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
use syncroh_core::planner::BlockRequest;

/// SplitMix64: small, seedable, good enough to pick schedules.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }

    pub fn chance(&mut self, per_mille: u32) -> bool {
        self.below(1000) < u64::from(per_mille)
    }
}

/// Fault rates, in parts per thousand.
#[derive(Clone, Copy, Debug)]
pub struct Faults {
    pub drop: u32,
    pub duplicate: u32,
    /// A scanned file that was being written, reported without a hash and rescanned later.
    pub unhashed: u32,
    /// A block fetch with no reachable source fails instead of waiting.
    pub fetch_fail: u32,
}

impl Faults {
    pub const NONE: Faults = Faults {
        drop: 0,
        duplicate: 0,
        unhashed: 0,
        fetch_fail: 100,
    };

    pub const DEFAULT: Faults = Faults {
        drop: 100,
        duplicate: 100,
        unhashed: 50,
        fetch_fail: 100,
    };
}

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
    /// The state the driver stored before executing the node's last `SendBatch`, as the
    /// planner's contract requires; a crash may lose everything after it.
    pub saved: Option<PlannerState>,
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
}

pub struct Sim {
    pub rng: Rng,
    pub now: Duration,
    pub world: World,
    pub spec: EffectiveSpec,
    pub guard: GuardSettings,
    pub faults: Faults,
    pub nodes: Vec<Node>,
    pub(crate) queue: Vec<Work>,
    pub(crate) cut: BTreeSet<(usize, usize)>,
    pub(crate) pulls: BTreeMap<u64, Pull>,
    pub(crate) next_pull: u64,
    /// Every record any node sent, in send order.
    pub published: Vec<FileRecord>,
    /// Invariant breaks seen while running, such as a vector that went backwards.
    pub violations: Vec<String>,
    pub steps: u64,
    /// Prints every event and its commands, for reading a failing run.
    pub trace: bool,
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
            violations: Vec::new(),
            steps: 0,
            trace: std::env::var_os("SIM_TRACE").is_some(),
        };
        for setup in setups {
            let fs = FakeFs::new(setup.mode);
            let planner = Planner::new(sim.config(&fs, 1), setup.key.clone(), &sim.spec).unwrap();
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
                saved: None,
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

    fn config(&self, fs: &FakeFs, epoch: u64) -> PlannerConfig {
        PlannerConfig {
            epoch,
            target: fs.target(),
            guard: self.guard,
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

    /// Runs one piece of queued work, chosen at random; false when nothing is queued.
    pub fn step(&mut self) -> bool {
        if self.queue.is_empty() {
            return false;
        }
        self.steps += 1;
        self.advance(400);
        let index = usize::try_from(self.rng.below(self.queue.len() as u64)).unwrap();
        let work = self.queue.swap_remove(index);
        self.run(work);
        true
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
        let commands = self.nodes[node].planner.handle(now, event);
        if let Some(event) = traced {
            println!("[{}] {} <- {event}", self.steps, self.nodes[node].name);
            for command in &commands {
                println!("    -> {command:?}");
            }
        }
        let rejected = commands
            .iter()
            .any(|command| matches!(command, Command::Report(StatusEvent::BatchRejected { .. })));
        self.check_monotonic(node);
        self.route(node, commands);
        rejected
    }

    fn check_monotonic(&mut self, node: usize) {
        let state = self.nodes[node].planner.state();
        let name = self.nodes[node].name;
        let steps = self.steps;
        let mut broken = Vec::new();
        // What the node knows of a path: its index record merged with the records still
        // pending there. First sync stores a local record concurrent with the cluster's one
        // while that one waits in the step, so the index record alone may dip.
        let mut known: BTreeMap<NfcPath, VersionVector> = BTreeMap::new();
        for record in state
            .entries
            .iter()
            .map(|entry| &entry.record)
            .chain(&state.pending)
        {
            let merged = known
                .get(&record.path)
                .map_or(record.version.clone(), |version| {
                    version.merge(&record.version)
                });
            known.insert(record.path.clone(), merged);
        }
        let seen = &mut self.nodes[node].seen_versions;
        for (path, version) in &known {
            if let Some(before) = seen.get(path)
                && !before.seen_by(version)
            {
                broken.push(format!(
                    "[{steps}] {name}: version of {path} went from {before:?} to {version:?}"
                ));
            }
            let merged = seen
                .get(path)
                .map_or(version.clone(), |before| before.merge(version));
            seen.insert(path.clone(), merged);
        }
        let seen_now = self.nodes[node].planner.batch_request().seen;
        let progress = &mut self.nodes[node].seen_progress;
        for (author, epochs) in seen_now {
            for now in epochs {
                let key = (author, now.epoch);
                if let Some(&before) = progress.get(&key)
                    && now.next_seq < before
                {
                    broken.push(format!(
                        "{name}: progress for an author in epoch {} went from {before} to {}",
                        now.epoch, now.next_seq
                    ));
                }
                progress.insert(key, now.next_seq);
            }
        }
        self.violations.extend(broken);
    }

    fn route(&mut self, node: usize, commands: Vec<Command>) {
        let incarnation = self.nodes[node].incarnation;
        for command in commands {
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
                Command::Rescan(scope) => self.queue_scan(node, scope),
                Command::SendBatch(batch) => {
                    self.nodes[node].saved = Some(self.nodes[node].planner.state());
                    self.send(node, batch);
                }
                Command::RequestBatches(request) => self.start_pull(node, request),
                Command::PauseFolder(reason) => self.nodes[node].paused = Some(reason),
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

    fn scan(&mut self, node: usize, scope: ScanScope) {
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
            }),
        );
    }

    /// The node's process dies and starts again from its saved state; work in flight is lost.
    pub fn restart(&mut self, node: usize) {
        let state = self.nodes[node].planner.state();
        self.restart_from(node, state);
    }

    /// The node crashes and restarts from the state stored before its last send, the oldest
    /// the save contract allows; whatever it learned since is lost and comes back by pulling
    /// and rescanning.
    pub fn restart_from_last_send(&mut self, node: usize) {
        let Some(state) = self.nodes[node].saved.clone() else {
            return self.restart(node);
        };
        // The index and progress may go back to what the saved state held.
        self.nodes[node].seen_versions.clear();
        self.nodes[node].seen_progress.clear();
        self.restart_from(node, state);
    }

    /// The node's process dies and starts again from `state`; work in flight is lost.
    pub fn restart_from(&mut self, node: usize, state: PlannerState) {
        let config = self.config(&self.nodes[node].fs, state.epoch);
        let key = self.nodes[node].key.clone();
        let (planner, commands) = Planner::restore(config, key, &self.spec, state).unwrap();
        let entry = &mut self.nodes[node];
        entry.planner = planner;
        entry.incarnation += 1;
        entry.parked_fetches.clear();
        self.check_monotonic(node);
        self.route(node, commands);
    }

    /// The node loses its index database and starts a new epoch (decision 62).
    pub fn reset_index(&mut self, node: usize) {
        let epoch = self.nodes[node].planner.state().epoch + 1;
        let config = self.config(&self.nodes[node].fs, epoch);
        let key = self.nodes[node].key.clone();
        let planner = Planner::new(config, key, &self.spec).unwrap();
        let entry = &mut self.nodes[node];
        entry.planner = planner;
        entry.incarnation += 1;
        entry.parked_fetches.clear();
        entry.paused = None;
        // The lost database took its saved state with it.
        entry.saved = None;
        entry.seen_versions.clear();
        entry.seen_progress.clear();
        entry.store.clear();
        self.handle(node, Event::IndexReset { epoch });
    }

    pub fn set_spec(&mut self, spec: EffectiveSpec) {
        self.spec = spec.clone();
        for node in 0..self.nodes.len() {
            self.handle(node, Event::SpecChanged(spec.clone()));
        }
    }

    /// The user resumes every folder the delete guard paused.
    pub fn confirm_guards(&mut self) {
        for node in 0..self.nodes.len() {
            if matches!(self.nodes[node].paused, Some(PauseReason::DeleteGuard(_))) {
                self.nodes[node].paused = None;
                self.handle(node, Event::GuardConfirmed);
            }
        }
    }

    /// Heals the network, turns faults off and runs until nothing changes: every node
    /// rescans and asks its peers each round, and a fetch nobody can serve fails. Returns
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
            for node in 0..self.nodes.len() {
                for request in std::mem::take(&mut self.nodes[node].parked_fetches) {
                    self.queue_event(node, Event::ApplyFailed { path: request.path });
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
}
