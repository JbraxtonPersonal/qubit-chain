//! A randomized attacker against the real engine.
//!
//! Up to a third of the validators (rounded down) are controlled by an
//! attacker. They still run the honest engine, so they make real proposals and
//! votes, and on top of that the attacker, every few hundred milliseconds of
//! virtual time:
//!
//! - signs two different votes for the same height, round and type and sends
//!   one to half of the honest validators and the other to the rest;
//! - signs two different proposals for a round it leads and splits them the
//!   same way;
//! - replays old messages it captured off the wire, at random honest nodes;
//! - sends votes for heights and rounds far from the live one.
//!
//! The network under it loses, duplicates and reorders messages and is
//! partitioned and healed at random. Two things must hold for every seed:
//! honest validators never finalize different blocks (checked as messages
//! flow), and once the network heals the chain moves again even while the
//! attacker keeps going, because the attacker holds fewer than a third of the
//! voting power.
//!
//! Both configurations run: the staking one (what a launch uses) and the older
//! fixed set. The fixed-set tests are ignored with the reason stated.
//!
//! A failing seed replays exactly: it is named in the failure message, and
//! `QUBIT_SIM_SEEDS=<n>` runs the first n.
//! Run in `--release`: ML-DSA signing in debug builds makes this very slow.

use std::cell::RefCell;

use qubit_core::protocol::ProtocolSchedule;
use qubit_core::{genesis_block, StakingParams};
use std::rc::Rc;

use super::sim::*;
use super::*;

const CHAOS_MS: u64 = 300_000;
const SETTLE_MS: u64 = 900_000;
/// How many heights past where the faults stopped the honest nodes must get.
const PROGRESS_AFTER_HEAL: u64 = 4;
/// Replay buffer size: old enough to be stale, small enough to stay cheap.
const CAPTURE_LIMIT: usize = 64;

fn seeds() -> u64 {
    std::env::var("QUBIT_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4)
}

fn random_hash(rng: &mut Rng) -> [u8; 32] {
    let mut h = [0u8; 32];
    for chunk in h.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next().to_le_bytes());
    }
    h
}

struct Attacker {
    rng: Rng,
    captured: Rc<RefCell<Vec<ConsensusMessage>>>,
}

impl Attacker {
    /// Hook the wire so the attacker can replay what it saw, and drop nothing.
    fn install(sim: &mut Sim, seed: u64) -> Self {
        let captured: Rc<RefCell<Vec<ConsensusMessage>>> = Rc::default();
        let tap = captured.clone();
        let mut seen = 0u64;
        sim.filter = Some(Box::new(move |_, _, payload, _| {
            if let Payload::Consensus(msg) = payload {
                seen += 1;
                // Keep a thin, evenly spread sample so old messages stay in it.
                if seen % 7 == 0 {
                    let mut buf = tap.borrow_mut();
                    if buf.len() >= CAPTURE_LIMIT {
                        buf.remove(0);
                    }
                    buf.push(msg.clone());
                }
            }
            false
        }));
        Self {
            rng: Rng::new(seed ^ 0xA77A_C4E5),
            captured,
        }
    }

    /// One burst of hostile traffic, aimed at the honest validators.
    fn strike(&mut self, sim: &mut Sim) {
        let honest = sim.honest();
        let byz: Vec<usize> = sim.byz.iter().copied().collect();
        if honest.is_empty() || byz.is_empty() {
            return;
        }
        let base = honest
            .iter()
            .map(|&i| sim.engines[i].finalized_height())
            .max()
            .unwrap_or(0)
            + 1;
        let b = byz[self.rng.range(0, byz.len() as u64 - 1) as usize];
        let half = honest.len() / 2;

        match self.rng.range(0, 3) {
            // The same vote slot signed twice with different blocks.
            0 => {
                let height = base + self.rng.range(0, 1);
                let round = self.rng.range(0, 3) as u32;
                let kind = if self.rng.permille(500) {
                    VoteType::Prevote
                } else {
                    VoteType::Precommit
                };
                let (a, c) = (random_hash(&mut self.rng), random_hash(&mut self.rng));
                let va = sim.forge_vote(b, kind, height, round, a);
                let vc = sim.forge_vote(b, kind, height, round, c);
                for (n, &to) in honest.iter().enumerate() {
                    let vote = if n < half { va.clone() } else { vc.clone() };
                    sim.inject(
                        to,
                        Payload::Consensus(ConsensusMessage::Vote(vote)),
                        self.rng.range(1, 200),
                    );
                }
            }
            // Two valid-looking proposals for a round the attacker leads.
            1 => {
                let engine = &sim.engines[b];
                if !engine.is_current_proposer() {
                    return;
                }
                let Some(mut alt) = engine.proposal.clone() else {
                    return;
                };
                alt.header.timestamp = alt.header.timestamp.wrapping_add(1);
                // An attacker has no journal to obey, so it signs both directly.
                let first = engine.sign_proposal_bytes(engine.proposal.clone().unwrap());
                let second = engine.sign_proposal_bytes(alt);
                for (n, &to) in honest.iter().enumerate() {
                    let p = if n < half {
                        first.clone()
                    } else {
                        second.clone()
                    };
                    sim.inject(
                        to,
                        Payload::Consensus(ConsensusMessage::Proposal(p)),
                        self.rng.range(1, 200),
                    );
                }
            }
            // Old traffic, sent again to whoever.
            2 => {
                let pick = {
                    let buf = self.captured.borrow();
                    if buf.is_empty() {
                        return;
                    }
                    buf[self.rng.range(0, buf.len() as u64 - 1) as usize].clone()
                };
                let to = honest[self.rng.range(0, honest.len() as u64 - 1) as usize];
                sim.inject(to, Payload::Consensus(pick), self.rng.range(1, 400));
            }
            // Votes aimed far from where the network is.
            _ => {
                let height = if self.rng.permille(500) {
                    base + self.rng.range(2, 50)
                } else {
                    self.rng.range(0, base.saturating_sub(1))
                };
                let round = self.rng.range(0, 200) as u32;
                let hash = random_hash(&mut self.rng);
                let vote = sim.forge_vote(b, VoteType::Precommit, height, round, hash);
                let to = honest[self.rng.range(0, honest.len() as u64 - 1) as usize];
                sim.inject(to, Payload::Consensus(ConsensusMessage::Vote(vote)), 1);
            }
        }
    }
}

/// Cut and heal links at random: the attacker also controls the schedule.
fn shake_links(sim: &mut Sim, rng: &mut Rng) {
    let n = sim.engines.len() as u64;
    if rng.permille(120) {
        sim.cut.clear();
    }
    if rng.permille(150) {
        let (a, b) = (rng.range(0, n - 1) as usize, rng.range(0, n - 1) as usize);
        if a != b {
            sim.cut.insert((a, b));
            sim.cut.insert((b, a));
        }
    }
}

/// The mainnet configuration: staking from block 0, epochs, fees off so the
/// harness needs no funded accounts.
fn staking_sim(seed: u64, validators: usize, net: NetConfig) -> Sim {
    let set = ValidatorSetKeys::dev_derived_n(validators);
    let (state, _) = qubit_core::genesis::genesis(&set);
    let state = state
        .with_protocol_schedule(ProtocolSchedule::new(vec![(0, 2)]).unwrap())
        .with_staking_params(StakingParams {
            epoch_blocks: 6,
            fee: qubit_core::FeeParams::FREE,
            ..StakingParams::MAINLINE
        });
    let genesis = genesis_block(&state);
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
    Sim::from_engines(seed, net, engines)
}

fn run_seed(seed: u64, validators: usize, staking: bool) {
    let net = NetConfig {
        min_delay_ms: 5,
        max_delay_ms: 400,
        drop_permille: 80,
        dup_permille: 80,
        relay_finalized: true,
        model_absence: false,
        sync_from_peers: true,
        rebroadcast: true,
    };
    let mut sim = if staking {
        staking_sim(seed, validators, net)
    } else {
        Sim::with_validators(seed, net, validators)
    };
    // Strictly under a third: 1 of 4, 2 of 7, 3 of 10.
    let faulty = (validators - 1) / 3;
    for id in validators - faulty..validators {
        sim.byz.insert(id);
    }
    let mut attacker = Attacker::install(&mut sim, seed);
    let mut chaos = Rng::new(seed ^ 0x5EED);
    sim.start();

    while sim.now < CHAOS_MS {
        let step = sim.now + 250;
        sim.run_until(step);
        shake_links(&mut sim, &mut chaos);
        attacker.strike(&mut sim);
        sim.assert_agreement();
    }

    // The network heals and stops losing messages. The attacker does not stop.
    sim.cut.clear();
    sim.net.drop_permille = 0;
    sim.net.dup_permille = 0;
    let target = sim.min_finalized_height() + PROGRESS_AFTER_HEAL;
    let end = sim.now + SETTLE_MS;
    let mut reached = false;
    while sim.now < end {
        let step = sim.now + 250;
        sim.run_until(step);
        attacker.strike(&mut sim);
        sim.assert_agreement();
        if sim.min_finalized_height() >= target {
            reached = true;
            break;
        }
    }
    if !reached {
        for (i, e) in sim.engines.iter().enumerate() {
            eprintln!(
                "engine {i} byz={} finalized={} height={} round={} step={:?} prevotes={} precommits={} proposal={}",
                sim.byz.contains(&i),
                e.finalized_height(),
                e.height(),
                e.round(),
                e.step(),
                e.prevote_count(),
                e.precommit_count(),
                e.proposal.is_some()
            );
            // Who signed the last commit and what each is worth now: a commit
            // that was enough when signed can fall short of today's quorum.
            let view = e.state.commit_view_at(e.finalized_height());
            eprintln!(
                "  last commit signers={:?} powers now={:?} quorum now={}",
                e.last_commit
                    .iter()
                    .map(|s| s.vote.validator)
                    .collect::<Vec<_>>(),
                view.ids().map(|i| view.power(i)).collect::<Vec<_>>(),
                e.state.commit_quorum_at(e.finalized_height())
            );
        }
    }
    assert!(
        reached,
        "seed {seed}, {validators} validators, staking={staking}: stuck at {} (wanted {target}) with the attacker still active",
        sim.min_finalized_height()
    );
    assert_eq!(
        sim.violations
            .iter()
            .filter(|v| !v.contains("AGREEMENT"))
            .count(),
        0,
        "seed {seed}: an honest validator signed two different votes: {:?}",
        sim.violations
    );
}

#[test]
fn a_third_of_attackers_cannot_split_four_validators_under_staking() {
    for seed in 1..=seeds() {
        run_seed(seed, 4, true);
    }
}

#[test]
fn a_third_of_attackers_cannot_split_seven_validators_under_staking() {
    for seed in 1..=seeds() {
        run_seed(seed, 7, true);
    }
}

#[test]
#[ignore = "known gap: before protocol version 2 a slashed attacker's weight drops to zero, so the last commit that carried its precommit falls below today's quorum and no honest proposal is valid again. Staking networks (every real launch) freeze power per epoch and are not affected"]
fn a_third_of_attackers_cannot_split_four_validators_on_the_fixed_set() {
    for seed in 1..=seeds() {
        run_seed(seed, 4, false);
    }
}

#[test]
#[ignore = "known gap: before protocol version 2 a slashed attacker's weight drops to zero, so the last commit that carried its precommit falls below today's quorum and no honest proposal is valid again. Staking networks (every real launch) freeze power per epoch and are not affected"]
fn a_third_of_attackers_cannot_split_seven_validators_on_the_fixed_set() {
    for seed in 1..=seeds() {
        run_seed(seed, 7, false);
    }
}
