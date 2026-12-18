//! Deterministic multi-engine simulator (test-only).
//!
//! WHY this exists: the existing engine tests deliver every message instantly
//! and in a fixed order, so they can only show that the happy path works. To
//! learn whether the engine is *safe* we need an adversarial network (delay,
//! loss, duplication, partitions) and scripted Byzantine validators, with a
//! seed so any failure replays exactly. The simulator drives the real
//! `ConsensusEngine`, not a model of it.
//!
//! Time is virtual milliseconds. Nothing here sleeps, so a long run only costs
//! the ML-DSA signing it triggers (run these tests with `--release`).
//!
//! Safety properties are checked as messages flow, not at the end, so the first
//! violation is reported with the time it happened.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;

/// Virtual time between `periodic_tick` calls; mirrors the node's ~2 s loop.
pub(super) const TICK_MS: u64 = 2_000;

/// Small seeded generator (xorshift64*). Not for security: it only needs to be
/// reproducible across machines, which an external RNG crate would not
/// guarantee between versions.
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub(super) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub(super) fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            lo
        } else {
            lo + self.next() % (hi - lo + 1)
        }
    }

    pub(super) fn permille(&mut self, p: u32) -> bool {
        p > 0 && self.next() % 1000 < u64::from(p)
    }
}

#[derive(Clone)]
pub(super) struct NetConfig {
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
    pub drop_permille: u32,
    pub dup_permille: u32,
    /// Mirror the node: every node that finalizes gossips the finalized block.
    pub relay_finalized: bool,
    /// Mirror the node's connectivity probe: a peer that cannot be heard is
    /// reported to the engine as absent. This is what makes quorum depend on
    /// each node's local view (gap D1 in docs/CONSENSUS_SPEC.md).
    pub model_absence: bool,
    /// Mirror the node's catch-up: every tick a node that is behind fetches the
    /// finalized blocks it is missing from a peer, as the runtime does over RPC.
    pub sync_from_peers: bool,
    /// Mirror the node's periodic re-send of what this validator has signed
    /// for the live round (every fourth tick). Without it a message lost
    /// while a peer was down is never repeated.
    pub rebroadcast: bool,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            min_delay_ms: 5,
            max_delay_ms: 300,
            drop_permille: 0,
            dup_permille: 0,
            relay_finalized: true,
            model_absence: false,
            sync_from_peers: false,
            rebroadcast: false,
        }
    }
}

/// A validator's saved votes, shared between the engine and the simulator so a
/// restart can reload them, as the node reloads its on-disk journal.
#[derive(Clone, Default)]
pub(super) struct SimJournal(
    Arc<Mutex<Vec<qubit_core::VoteRecord>>>,
    Arc<Mutex<Vec<qubit_core::ProposalRecord>>>,
);

impl VoteJournal for SimJournal {
    fn record(&mut self, record: &qubit_core::VoteRecord) -> Result<(), String> {
        self.0.lock().unwrap().push(*record);
        Ok(())
    }

    fn record_proposal(&mut self, record: &qubit_core::ProposalRecord) -> Result<(), String> {
        self.1.lock().unwrap().push(*record);
        Ok(())
    }
}

/// Boxing the block would only add noise to a test harness whose messages are
/// short-lived, so the size difference between variants is accepted.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub(super) enum Payload {
    Consensus(ConsensusMessage),
    Finalized(Block),
}

/// Returns `true` to drop a message: `(from, to, payload, now_ms)`.
pub(super) type DropFilter = Box<dyn FnMut(usize, usize, &Payload, u64) -> bool>;

pub(super) struct Sim {
    pub engines: Vec<ConsensusEngine>,
    pub now: u64,
    pub net: NetConfig,
    /// Directed links `(from, to)` that currently drop everything.
    pub cut: HashSet<(usize, usize)>,
    /// Crashed validators: they neither tick nor receive.
    pub down: HashSet<usize>,
    /// Attackers: excluded from the safety checks (they may sign anything). A
    /// byz validator is still run like any other unless it is also in `down`,
    /// which lets a test either script it fully or let it behave honestly
    /// until a chosen moment.
    pub byz: HashSet<usize>,
    /// Adversarial scheduler hook: return `true` to drop a message. Receives
    /// `(from, to, payload, now_ms)`. Models an attacker who controls the network.
    pub filter: Option<DropFilter>,
    pub violations: Vec<String>,
    /// Per engine: height -> proposal hash it finalized.
    pub finalized: Vec<BTreeMap<u64, [u8; 32]>>,
    /// Per validator: what it saved before signing.
    pub journals: Vec<SimJournal>,
    /// First finalized block seen at each height, for tests that tamper with it.
    pub blocks: BTreeMap<u64, Block>,
    queue: BTreeMap<(u64, u64), (usize, Payload)>,
    seq: u64,
    next_tick: u64,
    ticks: u64,
    rng: Rng,
    /// What each honest validator has signed, to catch a second, different
    /// signature for the same (height, round, type).
    signed_log: HashMap<(u8, u64, u32, bool), [u8; 32]>,
}

impl Sim {
    pub(super) fn new(seed: u64, net: NetConfig) -> Self {
        Self::with_validators(seed, net, VALIDATOR_COUNT)
    }

    /// A network of `validators` validators, all honest and running.
    pub(super) fn with_validators(seed: u64, net: NetConfig, validators: usize) -> Self {
        let set = ValidatorSetKeys::dev_derived_n(validators);
        let (state, genesis) = qubit_core::genesis::genesis(&set);
        let engines: Vec<_> = (0..validators as u8)
            .map(|v| {
                ConsensusEngine::with_genesis(
                    v,
                    state.clone(),
                    &genesis,
                    keys::dev_validator_keypair(v),
                    set.clone(),
                )
            })
            .collect();
        Self::from_engines(seed, net, engines)
    }

    /// A network of the given engines, which the caller has already built (for
    /// example with outsiders that join later).
    pub(super) fn from_engines(
        seed: u64,
        net: NetConfig,
        mut engines: Vec<ConsensusEngine>,
    ) -> Self {
        let journals: Vec<SimJournal> = engines.iter().map(|_| SimJournal::default()).collect();
        for (engine, journal) in engines.iter_mut().zip(&journals) {
            engine.set_vote_journal(Box::new(journal.clone()));
        }
        let n = engines.len();
        Self {
            engines,
            now: 0,
            net,
            cut: HashSet::new(),
            down: HashSet::new(),
            byz: HashSet::new(),
            filter: None,
            violations: Vec::new(),
            finalized: vec![BTreeMap::new(); n],
            journals,
            blocks: BTreeMap::new(),
            queue: BTreeMap::new(),
            seq: 0,
            next_tick: TICK_MS,
            ticks: 0,
            rng: Rng::new(seed),
            signed_log: HashMap::new(),
        }
    }

    /// Begin height 1 on every running validator.
    pub(super) fn start(&mut self) {
        for i in 0..self.engines.len() {
            if self.is_running(i) {
                let events = self.engines[i].start_height(1);
                self.route(i, events);
            }
        }
    }

    pub(super) fn is_running(&self, i: usize) -> bool {
        !self.down.contains(&i)
    }

    pub(super) fn honest(&self) -> Vec<usize> {
        (0..self.engines.len())
            .filter(|i| !self.byz.contains(i))
            .collect()
    }

    pub(super) fn min_finalized_height(&self) -> u64 {
        self.honest()
            .into_iter()
            .map(|i| self.engines[i].finalized_height())
            .min()
            .unwrap_or(0)
    }

    /// Like [`assert_safe`], but only for two honest validators finalizing
    /// different blocks. Lets a test guard agreement while a separate test
    /// tracks an unrelated signing gap.
    pub(super) fn assert_agreement(&self) {
        let bad: Vec<_> = self
            .violations
            .iter()
            .filter(|v| v.contains("AGREEMENT"))
            .collect();
        assert!(bad.is_empty(), "agreement violated: {bad:?}");
    }

    pub(super) fn assert_safe(&self) {
        assert!(
            self.violations.is_empty(),
            "safety violated (t={} ms): {}",
            self.now,
            self.violations.join("; ")
        );
    }

    /// Advance virtual time to `t_end`, delivering messages and ticking engines.
    pub(super) fn run_until(&mut self, t_end: u64) {
        loop {
            let next_msg = self.queue.keys().next().map(|k| k.0);
            let next_event = next_msg.map_or(self.next_tick, |m| m.min(self.next_tick));
            if next_event > t_end {
                break;
            }
            self.now = next_event;
            if self.next_tick <= next_msg.unwrap_or(u64::MAX) {
                self.tick_all();
                self.next_tick += TICK_MS;
            } else if let Some(key) = self.queue.keys().next().copied() {
                let (to, payload) = self.queue.remove(&key).expect("key just read");
                self.deliver(to, payload);
            }
        }
        self.now = t_end;
    }

    /// Run until `done` holds or `limit_ms` of virtual time has passed.
    pub(super) fn run_while(&mut self, limit_ms: u64, mut done: impl FnMut(&Sim) -> bool) -> bool {
        let end = self.now + limit_ms;
        while self.now < end {
            let step = (self.now + 25).min(end);
            self.run_until(step);
            if done(self) {
                return true;
            }
        }
        done(self)
    }

    fn tick_all(&mut self) {
        self.ticks += 1;
        if self.net.model_absence {
            self.refresh_absence();
        }
        for i in 0..self.engines.len() {
            if self.is_running(i) {
                if self.net.sync_from_peers {
                    self.catch_up(i);
                }
                let events = self.engines[i].periodic_tick();
                self.route(i, events);
                if self.net.rebroadcast && self.ticks % 4 == 0 {
                    let events = self.engines[i].rebroadcast_pending();
                    self.route(i, events);
                }
            }
        }
    }

    /// Hand engine `i` the finalized blocks it is missing, in order, from the
    /// copies the network has already agreed on.
    fn catch_up(&mut self, i: usize) {
        loop {
            let next = self.engines[i].finalized_height() + 1;
            let Some(block) = self.blocks.get(&next).cloned() else {
                return;
            };
            // The runtime's sync path applies via `catch_up_block`.
            let events = self.engines[i].catch_up_block(block);
            let advanced = self.engines[i].finalized_height() >= next;
            self.route(i, events);
            if !advanced {
                return;
            }
        }
    }

    /// Report to each engine which peers it can currently hear, as the node's
    /// connectivity probe does.
    fn refresh_absence(&mut self) {
        for i in 0..self.engines.len() {
            if !self.is_running(i) {
                continue;
            }
            for j in 0..self.engines.len() {
                if i == j {
                    continue;
                }
                let unreachable = self.cut.contains(&(j, i)) || self.down.contains(&j);
                let events = if unreachable {
                    self.engines[i].mark_validator_absent(j as u8)
                } else {
                    self.engines[i].mark_validator_present(j as u8)
                };
                self.route(i, events);
            }
        }
    }

    fn deliver(&mut self, to: usize, payload: Payload) {
        if !self.is_running(to) {
            return;
        }
        let events = match payload {
            Payload::Consensus(msg) => self.engines[to].handle_message(msg),
            Payload::Finalized(block) => self.engines[to].try_apply_gossip_finalized(block),
        };
        self.route(to, events);
    }

    /// Turn engine output into network traffic and record safety facts.
    fn route(&mut self, from: usize, events: Vec<ConsensusEvent>) {
        for event in events {
            match event {
                ConsensusEvent::Broadcast(msg) => {
                    self.log_signing(from, &msg);
                    for to in 0..self.engines.len() {
                        if to != from {
                            self.send(from, to, Payload::Consensus(msg.clone()));
                        }
                    }
                }
                ConsensusEvent::Finalized { height, block, .. } => {
                    self.record_final(from, height, &block);
                    if self.net.relay_finalized {
                        for to in 0..self.engines.len() {
                            if to != from {
                                self.send(from, to, Payload::Finalized(block.clone()));
                            }
                        }
                    }
                }
                ConsensusEvent::EnterRound { .. } => {}
            }
        }
    }

    fn send(&mut self, from: usize, to: usize, payload: Payload) {
        if self.cut.contains(&(from, to)) || self.rng.permille(self.net.drop_permille) {
            return;
        }
        let now = self.now;
        if let Some(filter) = self.filter.as_mut() {
            if filter(from, to, &payload, now) {
                return;
            }
        }
        let copies = if self.rng.permille(self.net.dup_permille) {
            2
        } else {
            1
        };
        for _ in 0..copies {
            let delay = self.rng.range(self.net.min_delay_ms, self.net.max_delay_ms);
            self.push(self.now + delay, to, payload.clone());
        }
    }

    fn push(&mut self, at: u64, to: usize, payload: Payload) {
        self.seq += 1;
        self.queue.insert((at, self.seq), (to, payload));
    }

    /// Attacker-controlled delivery: ignores cuts and loss, arrives after `delay_ms`.
    pub(super) fn inject(&mut self, to: usize, payload: Payload, delay_ms: u64) {
        self.push(self.now + delay_ms, to, payload);
    }

    fn log_signing(&mut self, from: usize, msg: &ConsensusMessage) {
        if self.byz.contains(&from) {
            return;
        }
        if let ConsensusMessage::Vote(sv) = msg {
            let v = &sv.vote;
            let key = (
                v.validator,
                v.height,
                v.round,
                v.vote_type == VoteType::Prevote,
            );
            if let Some(prev) = self.signed_log.insert(key, v.block_hash) {
                if prev != v.block_hash {
                    self.violations.push(format!(
                        "[t={} ms] validator {} signed two different {:?} votes at height {} round {} ({:02x?} then {:02x?})",
                        self.now, v.validator, v.vote_type, v.height, v.round,
                        &prev[..3], &v.block_hash[..3]
                    ));
                }
            }
        }
    }

    fn record_final(&mut self, from: usize, height: u64, block: &Block) {
        let hash = block.proposal_hash();
        self.finalized[from].insert(height, hash);
        self.blocks.entry(height).or_insert_with(|| block.clone());
        for other in self.honest() {
            if other == from {
                continue;
            }
            if let Some(theirs) = self.finalized[other].get(&height) {
                if *theirs != hash {
                    self.violations.push(format!(
                        "AGREEMENT: validators {from} and {other} finalized different blocks at height {height}"
                    ));
                }
            }
        }
    }

    /// Crash and restart validator `i` from its last durable snapshot, as the
    /// node does after a process restart. Anything the engine held only in
    /// memory (current-round votes, locks) is lost, exactly as in production.
    pub(super) fn restart(&mut self, i: usize) {
        let snapshot = self.engines[i].chain_snapshot();
        let next = snapshot.finalized_height + 1;
        let key = keys::dev_validator_keypair(i as u8);
        let set = ValidatorSetKeys::dev_derived();
        let outsider = self.engines[i].is_outsider();
        let seat = if outsider { 0 } else { i as u8 };
        let mut engine = ConsensusEngine::from_snapshot(seat, snapshot, key, set).unwrap();
        if outsider {
            engine = engine.as_outsider();
        }
        engine.restore_vote_records(self.journals[i].0.lock().unwrap().iter().copied());
        engine.restore_proposal_records(self.journals[i].1.lock().unwrap().iter().copied());
        engine.set_vote_journal(Box::new(self.journals[i].clone()));
        self.engines[i] = engine;
        let events = self.engines[i].start_height(next);
        self.route(i, events);
    }

    // --- Byzantine helpers -------------------------------------------------

    /// Like [`Sim::forge_vote`], but naming the seat explicitly. Under staking
    /// the seat a validator holds is not its engine number.
    pub(super) fn forge_vote_as(
        &self,
        engine: usize,
        seat: u8,
        vote_type: VoteType,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    ) -> SignedVote {
        let vote = Vote {
            vote_type,
            height,
            round,
            block_hash,
            validator: seat,
        };
        self.engines[engine].sign_vote(&vote)
    }

    /// A vote signed with validator `v`'s real key, for any content the test wants.
    pub(super) fn forge_vote(
        &self,
        v: usize,
        vote_type: VoteType,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    ) -> SignedVote {
        let vote = Vote {
            vote_type,
            height,
            round,
            block_hash,
            validator: v as u8,
        };
        self.engines[v].sign_vote(&vote)
    }
}
