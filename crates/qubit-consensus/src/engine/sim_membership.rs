//! Randomized membership churn on the real engine: validators join, add stake,
//! withdraw, leave, double-sign, crash and restart, over a lossy, reordering,
//! duplicating network. Whatever the seed does, every node must agree on every
//! block, nobody honest may sign two different votes, and the chain must keep
//! moving once the faults stop.
//!
//! A failing seed replays exactly: pass it in `QUBIT_SIM_SEEDS=<n>` for the
//! first n seeds, or look at the seed named in the failure message.
//! Run in `--release`: ML-DSA signing in debug builds makes this very slow.

use std::collections::HashMap;

use qubit_core::account::Account;
use qubit_core::protocol::ProtocolSchedule;
use qubit_core::transaction::TxBody;
use qubit_core::validator::DEV_TESTNET_BOND_AMOUNT;
use qubit_core::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
use qubit_core::{genesis_block, Address, StakingParams, Transaction};

use super::sim::*;
use super::*;

/// Genesis validators, then candidates that may join. Engine `i` is dev
/// validator `i`.
const GENESIS: usize = 4;
const CANDIDATES: usize = 5;
const EPOCH_BLOCKS: u64 = 6;
const STAKE: u128 = DEV_TESTNET_BOND_AMOUNT;
/// How long the faults run, then how long the network gets to settle.
const CHAOS_MS: u64 = 400_000;
const SETTLE_MS: u64 = 600_000;
/// Blocks every honest node must have finalized by the end.
const TARGET_HEIGHT: u64 = 45;

fn seeds() -> u64 {
    std::env::var("QUBIT_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4)
}

fn address_of(i: usize) -> Address {
    Address::from_public_key(&dev_validator_keypair(i as u8).public.0)
}

fn build(seed: u64) -> Sim {
    let (mut state, _) = qubit_core::dev_genesis();
    state = state
        .with_protocol_schedule(ProtocolSchedule::new(vec![(0, 2)]).unwrap())
        .with_staking_params(StakingParams {
            epoch_blocks: EPOCH_BLOCKS,
            fee: qubit_core::FeeParams::FREE,
            ..StakingParams::MAINLINE
        });
    for i in GENESIS..GENESIS + CANDIDATES {
        state.insert_account(address_of(i), Account::new(3 * STAKE));
    }
    let genesis = genesis_block(&state);
    let set = ValidatorSetKeys::dev_derived();
    let mut engines: Vec<_> = (0..GENESIS as u8)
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
    for i in GENESIS..GENESIS + CANDIDATES {
        engines.push(
            ConsensusEngine::with_genesis(
                0,
                state.clone(),
                &genesis,
                keys::dev_validator_keypair(i as u8),
                set.clone(),
            )
            .as_outsider(),
        );
    }
    let net = NetConfig {
        min_delay_ms: 5,
        max_delay_ms: 400,
        drop_permille: 20,
        dup_permille: 20,
        sync_from_peers: true,
        rebroadcast: true,
        ..NetConfig::default()
    };
    Sim::from_engines(seed, net, engines)
}

/// What the run did, so the test can insist that something actually happened.
#[derive(Default, Debug)]
struct Tally {
    joins: u32,
    partial_unbonds: u32,
    leaves: u32,
    double_signs: u32,
    crashes: u32,
    /// Outcomes read from the final state, as opposed to actions attempted.
    seated_beyond_genesis: u32,
    banned: u32,
    left_the_set: u32,
}

struct Chaos {
    rng: Rng,
    tally: Tally,
    /// When each key may next be given a transaction, so one is never queued
    /// behind another that has not landed.
    next_tx_at: HashMap<usize, u64>,
    crashed: Option<(usize, u64)>,
    equivocated: bool,
}

impl Chaos {
    /// The state the first running engine has finalized. Every honest engine
    /// agrees on it up to how far it has got.
    fn view(sim: &Sim) -> usize {
        (0..sim.engines.len())
            .filter(|i| sim.is_running(*i))
            .max_by_key(|i| sim.engines[*i].finalized_height())
            .expect("at least one engine runs")
    }

    fn submit(&mut self, sim: &mut Sim, who: usize, body: TxBody) {
        let reader = Self::view(sim);
        let nonce = sim.engines[reader]
            .state()
            .account(&address_of(who))
            .map_or(0, |a| a.nonce);
        let keypair = dev_validator_keypair(who as u8);
        let tx = Transaction {
            fee_cap: 0,
            tip: 0,
            sender: keypair.public.0,
            nonce,
            body,
        };
        let signed = SignedTransaction {
            signature: keypair
                .sign(&tx.signing_bytes(sim.engines[reader].state().chain_id()))
                .0,
            tx,
        };
        for i in 0..sim.engines.len() {
            if sim.is_running(i) {
                let _ = sim.engines[i].submit_transaction(signed.clone());
            }
        }
        self.next_tx_at.insert(who, sim.now + 40_000);
    }

    fn ready(&self, sim: &Sim, who: usize) -> bool {
        self.next_tx_at.get(&who).is_none_or(|t| sim.now >= *t)
    }

    /// One random action, chosen from what the chain looks like right now.
    fn act(&mut self, sim: &mut Sim) {
        let reader = Self::view(sim);
        let registry = sim.engines[reader].state().registry().clone();
        let bonded = |i: usize| {
            registry
                .get(&dev_validator_keypair(i as u8).public.0)
                .map_or(0, |e| e.bonded)
        };
        let registered: Vec<usize> = (0..GENESIS + CANDIDATES)
            .filter(|i| bonded(*i) > 0)
            .collect();

        match self.rng.range(0, 9) {
            // A candidate joins.
            0..=2 => {
                let fresh: Vec<usize> = (GENESIS..GENESIS + CANDIDATES)
                    .filter(|i| bonded(*i) == 0 && self.ready(sim, *i))
                    .collect();
                if let Some(&who) =
                    fresh.get(self.rng.range(0, fresh.len().max(1) as u64 - 1) as usize)
                {
                    let body = TxBody::Bond {
                        kem_key: dev_validator_kem_keypair(who as u8).public.0,
                        amount: STAKE,
                    };
                    self.submit(sim, who, body);
                    self.tally.joins += 1;
                }
            }
            // Someone adds stake or withdraws part of it.
            3..=4 => {
                let ready: Vec<usize> = registered
                    .iter()
                    .copied()
                    .filter(|i| self.ready(sim, *i))
                    .collect();
                if let Some(&who) =
                    ready.get(self.rng.range(0, ready.len().max(1) as u64 - 1) as usize)
                {
                    let body = if self.rng.permille(500)
                        && sim.engines[reader]
                            .state()
                            .account(&address_of(who))
                            .is_some_and(|a| a.balance >= STAKE / 2)
                    {
                        TxBody::Bond {
                            kem_key: dev_validator_kem_keypair(who as u8).public.0,
                            amount: STAKE / 2,
                        }
                    } else {
                        TxBody::BeginUnbond {
                            amount: bonded(who) / 4,
                        }
                    };
                    if matches!(body, TxBody::BeginUnbond { .. }) {
                        self.tally.partial_unbonds += 1;
                    }
                    self.submit(sim, who, body);
                }
            }
            // Someone leaves entirely, but never below a set that can still
            // lose one machine and keep a quorum.
            5 => {
                if registered.len() >= 6 {
                    let ready: Vec<usize> = registered
                        .iter()
                        .copied()
                        .filter(|i| self.ready(sim, *i))
                        .collect();
                    if let Some(&who) =
                        ready.get(self.rng.range(0, ready.len().max(1) as u64 - 1) as usize)
                    {
                        let body = TxBody::BeginUnbond {
                            amount: bonded(who),
                        };
                        self.submit(sim, who, body);
                        self.tally.leaves += 1;
                    }
                }
            }
            // A member double-signs. Once per run, and only with room to spare.
            6 => {
                if !self.equivocated && registered.len() >= 6 {
                    let members: Vec<usize> = (0..sim.engines.len())
                        .filter(|i| sim.engines[*i].is_member() && sim.is_running(*i))
                        .collect();
                    if let Some(&who) =
                        members.get(self.rng.range(0, members.len().max(1) as u64 - 1) as usize)
                    {
                        let engine = &sim.engines[who];
                        let seat = engine.validator_id();
                        let (height, round) = (engine.height(), engine.round());
                        let a = sim.forge_vote_as(
                            who,
                            seat,
                            VoteType::Prevote,
                            height,
                            round,
                            [0xA1; 32],
                        );
                        let b = sim.forge_vote_as(
                            who,
                            seat,
                            VoteType::Prevote,
                            height,
                            round,
                            [0xB2; 32],
                        );
                        for to in 0..sim.engines.len() {
                            sim.inject(
                                to,
                                Payload::Consensus(ConsensusMessage::Vote(a.clone())),
                                20,
                            );
                            sim.inject(
                                to,
                                Payload::Consensus(ConsensusMessage::Vote(b.clone())),
                                40,
                            );
                        }
                        self.equivocated = true;
                        self.tally.double_signs += 1;
                    }
                }
            }
            // One machine at a time goes down for a while and comes back from disk.
            7..=8 => {
                if self.crashed.is_none() {
                    let who = self.rng.range(0, sim.engines.len() as u64 - 1) as usize;
                    sim.down.insert(who);
                    self.crashed = Some((who, sim.now + self.rng.range(15_000, 60_000)));
                    self.tally.crashes += 1;
                }
            }
            _ => {}
        }
    }

    fn heal_if_due(&mut self, sim: &mut Sim, force: bool) {
        if let Some((who, until)) = self.crashed {
            if force || sim.now >= until {
                sim.down.remove(&who);
                sim.restart(who);
                self.crashed = None;
            }
        }
    }
}

/// Where every engine stands, for a failure message.
fn dump(sim: &mut Sim) -> String {
    let mut out = String::new();
    for (i, e) in sim.engines.iter().enumerate() {
        let set = e.state().active_sets().last();
        out.push_str(&format!(
            "engine {i}: down={} finalized={} live={} round={} member={} seat={} halted={} view={} latest_set_start={:?} latest_set={} registry={} step={:?}\n",
            sim.down.contains(&i),
            e.finalized_height(),
            e.height(),
            e.round(),
            e.is_member(),
            e.validator_id(),
            e.halted_insufficient_validators(),
            e.view_keys().len(),
            set.map(|s| s.start_height),
            set.map_or(0, |s| s.members.len()),
            e.state().registry().len(),
            e.debug_view().step,
        ));
    }
    // Would the next proposals even be accepted?
    let h = sim.engines.iter().map(|e| e.height()).max().unwrap_or(1);
    for round in 0..3u32 {
        let seat = sim.engines[0].proposer_for(h, round);
        let Some(p) = sim
            .engines
            .iter()
            .position(|e| e.is_member() && e.validator_id() == seat && e.height() == h)
        else {
            out.push_str(&format!(
                "round {round}: proposer seat {seat} has no live member engine\n"
            ));
            continue;
        };
        match sim.engines[p].build_proposal_block() {
            None => out.push_str(&format!("round {round}: engine {p} builds no proposal\n")),
            Some(block) => {
                for (i, e) in sim.engines.iter().enumerate() {
                    let root_ok = e.state().preview_state_root_after_proposal(&block);
                    let ok = root_ok.as_ref().ok() == Some(&block.header.state_root);
                    let ev: Vec<_> = block
                        .evidence
                        .iter()
                        .map(|x| e.state().check_evidence(x, block.header.height).is_err())
                        .collect();
                    out.push_str(&format!(
                        "round {round}: engine {p} proposal ({} tx, {} evidence) checked by {i}: root_ok={ok} preview={:?} evidence_bad={ev:?} prev_ok={}\n",
                        block.transactions.len(),
                        block.evidence.len(),
                        root_ok.as_ref().err(),
                        block.header.prev_hash == e.last_finalized_hash,
                    ));
                }
            }
        }
    }
    out
}

fn run_seed(seed: u64) -> Tally {
    let mut sim = build(seed);
    let mut chaos = Chaos {
        rng: Rng::new(seed ^ 0xC0FFEE),
        tally: Tally::default(),
        next_tx_at: HashMap::new(),
        crashed: None,
        equivocated: false,
    };
    sim.start();

    // Faults, in steps of a few seconds of virtual time.
    while sim.now < CHAOS_MS {
        let step_end = sim.now + chaos.rng.range(4_000, 12_000);
        sim.run_until(step_end);
        chaos.heal_if_due(&mut sim, false);
        chaos.act(&mut sim);
    }
    // Faults stop. Everything comes back and the network gets time to settle.
    chaos.heal_if_due(&mut sim, true);
    sim.cut.clear();
    sim.net.drop_permille = 0;
    sim.net.dup_permille = 0;
    let settled = sim.run_while(SETTLE_MS, |s| s.min_finalized_height() >= TARGET_HEIGHT);

    sim.assert_safe();
    assert!(
        settled,
        "seed {seed}: the chain stalled at height {} (wanted {TARGET_HEIGHT}); {:?}\n{}",
        sim.min_finalized_height(),
        chaos.tally,
        dump(&mut sim)
    );

    // Engines at the same height must hold identical state, and nobody may
    // hold a validator the chain has banned.
    let mut by_height: HashMap<u64, Vec<usize>> = HashMap::new();
    for i in 0..sim.engines.len() {
        by_height
            .entry(sim.engines[i].finalized_height())
            .or_default()
            .push(i);
    }
    for (height, group) in &by_height {
        let first = &sim.engines[group[0]];
        for &i in &group[1..] {
            let e = &sim.engines[i];
            assert_eq!(
                e.state().state_root(),
                first.state().state_root(),
                "seed {seed}: engines {} and {i} disagree at height {height}",
                group[0]
            );
            assert_eq!(e.state().registry(), first.state().registry());
            assert_eq!(e.state().active_sets(), first.state().active_sets());
        }
    }
    let reader = &sim.engines[Chaos::view(&sim)];
    let latest = reader.state().active_sets().last().unwrap();
    for member in &latest.members {
        // A member that withdrew or was banned mid-epoch keeps its seat until
        // the boundary, so its stake may be gone; it must still be known.
        assert!(
            reader.state().registry().get(&member.key).is_some(),
            "seed {seed}: a member the registry does not know"
        );
    }
    // The set must not carry more than a third new power in one epoch, which
    // is what keeps old certificates checkable. Compare consecutive sets.
    for pair in reader.state().active_sets().windows(2) {
        let (old, new) = (&pair[0], &pair[1]);
        let added: u128 = new
            .members
            .iter()
            .map(|m| {
                let before = old
                    .members
                    .iter()
                    .find(|o| o.key == m.key)
                    .map_or(0, |o| o.power);
                m.power.saturating_sub(before)
            })
            .sum();
        assert!(
            added <= old.total_power() / 3,
            "seed {seed}: epoch at {} added {added} of {}",
            new.start_height,
            old.total_power()
        );
    }
    // What the chain actually did, not what the script tried.
    let mut seated: std::collections::HashSet<_> = std::collections::HashSet::new();
    for set in reader.state().active_sets() {
        seated.extend(set.members.iter().map(|m| m.key));
    }
    let genesis_keys: std::collections::HashSet<_> = (0..GENESIS)
        .map(|i| dev_validator_keypair(i as u8).public.0)
        .collect();
    chaos.tally.seated_beyond_genesis = seated.difference(&genesis_keys).count() as u32;
    chaos.tally.banned = reader
        .state()
        .registry()
        .iter()
        .filter(|(_, e)| e.banned)
        .count() as u32;
    // Only the newest sets are kept, so "left" is read from the registry:
    // a key that has nothing bonded, or is banned, and holds no seat now.
    chaos.tally.left_the_set = reader
        .state()
        .registry()
        .iter()
        .filter(|(k, e)| {
            (e.bonded == 0 || e.banned) && !latest.members.iter().any(|m| &m.key == *k)
        })
        .count() as u32;
    chaos.tally
}

#[test]
fn random_membership_churn_keeps_every_node_in_agreement() {
    let mut total = Tally::default();
    for seed in 1..=seeds() {
        let t = run_seed(seed);
        eprintln!("seed {seed}: {t:?}");
        total.joins += t.joins;
        total.partial_unbonds += t.partial_unbonds;
        total.leaves += t.leaves;
        total.double_signs += t.double_signs;
        total.crashes += t.crashes;
        total.seated_beyond_genesis += t.seated_beyond_genesis;
        total.banned += t.banned;
        total.left_the_set += t.left_the_set;
    }
    // A run where nothing happened would pass for the wrong reason.
    assert!(total.joins > 0 && total.crashes > 0, "{total:?}");
    assert!(
        total.seated_beyond_genesis > 0 && total.left_the_set > 0 && total.banned > 0,
        "the churn did not change the set: {total:?}"
    );
}
