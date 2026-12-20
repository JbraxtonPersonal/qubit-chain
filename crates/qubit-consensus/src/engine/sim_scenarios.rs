//! Hostile-network and Byzantine scenarios run against the real engine.
//!
//! Tests that pass are regression guards. A test marked `#[ignore = "..."]`
//! states a property the engine does NOT have yet, and the reason names the gap
//! from docs/CONSENSUS_SPEC.md section 2. Run `cargo test -p qubit-consensus
//! --release sim_scenarios -- --ignored` to watch each one fail; when a gap is
//! fixed, delete its `ignore` so it guards the fix.
//!
//! Run in `--release`: ML-DSA signing in debug builds makes these very slow.

use super::sim::*;
use super::*;

fn quiet() -> NetConfig {
    NetConfig::default()
}

// --- Baselines: the simulator itself must be trustworthy ------------------

#[test]
fn clean_network_makes_progress() {
    let mut sim = Sim::new(1, quiet());
    sim.start();
    let reached = sim.run_while(600_000, |s| s.min_finalized_height() >= 5);
    sim.assert_safe();
    assert!(
        reached,
        "only reached height {}",
        sim.min_finalized_height()
    );
}

#[test]
fn lossy_duplicating_network_never_disagrees() {
    for seed in 1..=3 {
        let net = NetConfig {
            drop_permille: 100,
            dup_permille: 50,
            ..quiet()
        };
        let mut sim = Sim::new(seed, net);
        sim.start();
        sim.run_until(300_000);
        sim.assert_safe();
    }
}

#[test]
fn even_partition_then_heal_never_disagrees() {
    let net = NetConfig {
        model_absence: true,
        ..quiet()
    };
    let mut sim = Sim::new(5, net);
    sim.start();
    sim.run_until(30_000);
    for a in [0usize, 1] {
        for b in [2usize, 3] {
            sim.cut.insert((a, b));
            sim.cut.insert((b, a));
        }
    }
    sim.run_until(150_000);
    sim.cut.clear();
    sim.run_until(450_000);
    sim.assert_agreement();
}

/// A plain 2/2 partition that heals: both halves halt, then resume. Resuming
/// restarts the live height at round 0, which clears the record of what the
/// validator already signed, so it signs a second, different prevote.
#[test]
fn partition_heal_does_not_make_honest_validators_double_sign() {
    let net = NetConfig {
        model_absence: true,
        ..quiet()
    };
    let mut sim = Sim::new(5, net);
    sim.start();
    sim.run_until(30_000);
    for a in [0usize, 1] {
        for b in [2usize, 3] {
            sim.cut.insert((a, b));
            sim.cut.insert((b, a));
        }
    }
    sim.run_until(150_000);
    sim.cut.clear();
    sim.run_until(450_000);
    sim.assert_safe();
}

// --- Gap D4: nothing durable about what a validator already signed --------

#[test]
fn restarted_validator_signs_at_most_one_prevote_per_round() {
    let mut sim = Sim::new(7, quiet());
    sim.start();
    let voted = sim.run_while(60_000, |s| s.engines[2].signed_prevotes.contains_key(&2));
    assert!(voted, "validator 2 never prevoted");
    // Cut it off so it cannot re-learn the proposal; after the restart it only
    // has its own timeouts to go on.
    sim.filter = Some(Box::new(|_, to, _, _| to == 2));
    sim.restart(2);
    sim.run_until(sim.now + 60_000);
    sim.assert_safe();
}

// --- Gap D5: only the round's proposer can finalize -----------------------

/// The proposer finalizes and persists block A, then crashes before relaying
/// it. No attacker is involved. The other three each hold a precommit quorum
/// for A but may not finalize it themselves, and once they mark the proposer
/// absent they abandon the round and finalize a different block at the same
/// height. When the proposer returns, two blocks were final at height 1.
#[test]
fn crashed_proposer_after_finalizing_does_not_fork_the_chain() {
    let net = NetConfig {
        model_absence: true,
        ..quiet()
    };
    let mut sim = Sim::new(3, net);
    sim.filter = Some(Box::new(|from, _, payload, _| {
        from == 1 && matches!(payload, Payload::Finalized(_))
    }));
    sim.start();
    let finalized = sim.run_while(60_000, |s| s.engines[1].finalized_height() >= 1);
    assert!(finalized, "proposer never finalized height 1");
    sim.down.insert(1);
    sim.run_until(sim.now + 240_000);
    sim.assert_agreement();
}

/// The proposer withholds the finalized block from two validators. They hold a
/// full precommit quorum but never finalize, because only the proposer may.
#[test]
fn validators_with_a_precommit_quorum_finalize_without_the_proposer() {
    let mut sim = Sim::new(11, quiet());
    sim.byz.insert(1);
    sim.filter = Some(Box::new(|from, to, payload, _| {
        matches!(payload, Payload::Finalized(_)) && (to == 2 || to == 3) && (from == 0 || from == 1)
    }));
    sim.start();
    let first = sim.run_while(120_000, |s| s.engines[0].finalized_height() >= 1);
    assert!(first, "validators 0 and 1 never finalized height 1");
    let caught_up = sim.run_while(300_000, |s| {
        s.engines[2].finalized_height() >= 1 && s.engines[3].finalized_height() >= 1
    });
    sim.assert_safe();
    assert!(caught_up, "validators 2 and 3 are stuck holding a quorum");
}

// --- Gaps D6, D7, D9: probes on certificates and round skipping -----------

/// First block finalized by an honest run, for tests that tamper with it.
fn first_block() -> Block {
    let mut sim = Sim::new(1, quiet());
    sim.start();
    assert!(sim.run_while(120_000, |s| s.min_finalized_height() >= 1));
    sim.blocks[&1].clone()
}

/// Rebuild a block's certificate from `(validator, round)` precommits, each
/// signed with that validator's real key, as an attacker holding those votes could.
fn with_certificate(sim: &Sim, block: &Block, votes: &[(usize, u32)]) -> Block {
    let hash = block.proposal_hash();
    let mut out = block.clone();
    out.commit_precommits = votes
        .iter()
        .map(|&(v, round)| sim.forge_vote(v, VoteType::Precommit, block.header.height, round, hash))
        .collect();
    out.commit_participants =
        votes
            .iter()
            .fold(qubit_core::ValidatorBitmap::empty(4), |mut m, &(v, _)| {
                m.set(v as usize);
                m
            });
    out
}

/// A certificate must be one round's quorum. This one stitches together
/// precommits cast in rounds 0, 3 and 7, which no single round ever produced.
#[test]
fn certificate_mixing_rounds_is_rejected() {
    let helper = Sim::new(1, quiet());
    let tampered = with_certificate(&helper, &first_block(), &[(0, 0), (2, 3), (3, 7)]);
    let (state, genesis) = qubit_core::dev_genesis();
    let mut fresh = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    fresh.apply_external_finalized_block(tampered);
    assert_eq!(
        fresh.finalized_height(),
        0,
        "accepted a mixed-round certificate"
    );
}

/// A block's identity must not depend on which valid quorum signed it, or two
/// honest nodes holding different valid certificates disagree on the chain hash.
#[test]
fn block_identity_does_not_depend_on_certificate_subset() {
    let helper = Sim::new(1, quiet());
    let block = first_block();
    let a = with_certificate(&helper, &block, &[(0, 0), (2, 0), (3, 0)]);
    let b = with_certificate(&helper, &block, &[(0, 0), (1, 0), (2, 0)]);
    assert_eq!(a.proposal_hash(), b.proposal_hash());
    assert_eq!(
        a.hash(),
        b.hash(),
        "same block, two valid certificates, two chain hashes"
    );
}

/// One validator's message for a far-future round must not move a node. The
/// skip rule needs more than one third of the voting weight (2 of 4 here).
#[test]
fn one_validator_cannot_pull_a_node_into_a_later_round() {
    let mut sim = Sim::new(1, quiet());
    sim.byz.insert(1);
    sim.down.insert(1);
    sim.start();
    let early = sim.forge_vote(1, VoteType::Prevote, 1, 5, [9u8; 32]);
    sim.inject(2, Payload::Consensus(ConsensusMessage::Vote(early)), 1);
    sim.run_until(100);
    assert_eq!(
        sim.engines[2].round(),
        0,
        "moved to round {}",
        sim.engines[2].round()
    );
}

// --- Validator sets that are not four -------------------------------------
//
// The same engine, with a different number of validators. Quorum, proposer
// rotation, round skipping and the participation bitmap all come from the
// state, so these run the real thing at other sizes.

fn height_of_running(sim: &Sim) -> u64 {
    (0..sim.engines.len())
        .filter(|i| sim.is_running(*i))
        .map(|i| sim.engines[i].finalized_height())
        .min()
        .unwrap_or(0)
}

#[test]
fn seven_validators_make_progress_and_agree() {
    for seed in 1..=3 {
        let mut sim = Sim::with_validators(seed, quiet(), 7);
        sim.start();
        let reached = sim.run_while(600_000, |s| s.min_finalized_height() >= 4);
        sim.assert_safe();
        assert!(
            reached,
            "seed {seed}: only reached height {}",
            sim.min_finalized_height()
        );
    }
}

/// Used to stall for some seeds: three validators locked on one block and four
/// on another, because a locked block re-proposed by a validator other than its
/// builder was always rejected, and a proposal for the next round arriving a
/// moment early was dropped.
#[test]
fn seven_validators_never_stall_for_any_seed() {
    for (n, seed) in [
        (5usize, 2u64),
        (6, 1),
        (7, 11),
        (7, 4),
        (7, 9),
        (8, 3),
        (10, 5),
    ] {
        let mut sim = Sim::with_validators(seed, quiet(), n);
        sim.start();
        let reached = sim.run_while(900_000, |s| s.min_finalized_height() >= 4);
        sim.assert_safe();
        assert!(
            reached,
            "{n} validators, seed {seed}: only reached height {}",
            sim.min_finalized_height()
        );
    }
}

#[test]
fn seven_validators_keep_going_with_two_down_and_stop_safely_with_three() {
    // Quorum is 5 of 7, so two failures are survivable.
    let mut sim = Sim::with_validators(12, quiet(), 7);
    sim.down.insert(5);
    sim.down.insert(6);
    sim.start();
    sim.run_while(900_000, |s| height_of_running(s) >= 3);
    sim.assert_safe();
    assert!(
        height_of_running(&sim) >= 3,
        "stalled with two of seven down"
    );

    // Three down leaves four, below quorum: no progress, and no disagreement.
    let mut sim = Sim::with_validators(13, quiet(), 7);
    for id in [4, 5, 6] {
        sim.down.insert(id);
    }
    sim.start();
    sim.run_until(120_000);
    sim.assert_safe();
    assert_eq!(height_of_running(&sim), 0, "finalized without a quorum");
}

#[test]
fn ten_validators_survive_three_failures() {
    // Quorum is 7 of 10.
    let mut sim = Sim::with_validators(14, quiet(), 10);
    for id in [7, 8, 9] {
        sim.down.insert(id);
    }
    sim.start();
    sim.run_while(1_200_000, |s| height_of_running(s) >= 3);
    sim.assert_safe();
    assert!(
        height_of_running(&sim) >= 3,
        "stalled with three of ten down"
    );
}

/// A node that was shown a different proposal than the one the network
/// decided on still takes the decided block when it arrives by gossip, since
/// the block carries its own proof (a supermajority commit certificate).
#[test]
fn a_certified_block_over_gossip_beats_a_different_local_proposal() {
    let mut network = Sim::new(21, quiet());
    network.start();
    assert!(network.run_while(300_000, |s| s.min_finalized_height() >= 1));
    let decided = network.blocks.get(&1).expect("height 1 finalized").clone();

    // A separate node at height 1 holding a proposal of its own.
    let mut lone = Sim::new(22, quiet());
    let engine = &mut lone.engines[3];
    let _ = engine.start_height(1);
    let mut other = decided.clone();
    other.header.timestamp += 1;
    other.commit_precommits.clear();
    engine.proposal = Some(other);
    assert_ne!(
        engine.proposal.as_ref().unwrap().proposal_hash(),
        decided.proposal_hash()
    );

    let events = engine.try_apply_gossip_finalized(decided.clone());
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ConsensusEvent::Finalized { height: 1, .. })),
        "the certified block was not taken"
    );
    assert_eq!(engine.finalized_height(), 1);
    assert_eq!(engine.last_finalized_hash(), decided.hash());
}

/// The same path must still refuse a block whose certificate is forged.
#[test]
fn a_gossiped_block_with_a_broken_certificate_is_still_refused() {
    let mut network = Sim::new(23, quiet());
    network.start();
    assert!(network.run_while(300_000, |s| s.min_finalized_height() >= 1));
    let mut forged = network.blocks.get(&1).unwrap().clone();
    forged.commit_precommits.clear();

    let mut lone = Sim::new(24, quiet());
    let engine = &mut lone.engines[3];
    let _ = engine.start_height(1);
    let events = engine.try_apply_gossip_finalized(forged);
    assert!(events.is_empty());
    assert_eq!(engine.finalized_height(), 0);
}

// --- Presence is for monitoring, never for consensus ------------------------

/// A validator can be reachable through a relay while a node has no direct
/// connection to it. Every node here wrongly believes some other validator is
/// gone, each a different one. Nobody has actually failed, so the chain must
/// keep finalizing and every node must agree.
#[test]
fn wrong_and_different_beliefs_about_who_is_absent_do_not_stall_the_chain() {
    for seed in 1..=3 {
        let mut sim = Sim::new(seed, quiet());
        sim.start();
        for i in 0..4usize {
            // Node i believes node (i + 1) % 4 is absent. Repeated, as the
            // node's own probe repeats it every few seconds.
            sim.engines[i].mark_validator_absent(((i + 1) % 4) as u8);
        }
        let reached = sim.run_while(600_000, |s| s.min_finalized_height() >= 6);
        sim.assert_safe();
        assert!(
            reached,
            "seed {seed}: beliefs about absence stalled the chain at height {}",
            sim.min_finalized_height()
        );
    }
}

/// Absence beliefs must not drop votes that were really received: a node that
/// believes two validators are gone still counts their votes toward quorum, and
/// still sees the same quorum number as everyone else.
#[test]
fn absence_beliefs_do_not_change_the_quorum_or_discard_votes() {
    let (state, genesis) = qubit_core::dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    let before = e.effective_quorum();
    e.mark_validator_absent(1);
    e.mark_validator_absent(2);
    e.mark_validator_absent(3);
    assert_eq!(
        e.effective_quorum(),
        before,
        "quorum follows the agreed state"
    );
    for id in 0..4u8 {
        assert!(e.is_participating(id), "validator {id} still counts");
    }
    // The monitoring view still reports what this node can reach.
    assert_eq!(e.debug_view().absent_count, 3);
}

/// There is no ceiling on rounds: after more failed rounds than the old limit
/// of ten per validator, a nil precommit quorum still moves the height on.
#[test]
fn a_height_keeps_advancing_past_the_old_round_ceiling() {
    use qubit_core::consensus_vote::{Vote, VoteType};
    let (state, genesis) = qubit_core::dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    let start = e.height;
    // Four validators: the old ceiling was round 40.
    let far = 45u32;
    e.enter_round(far);
    assert_eq!(e.round, far);
    for id in 0..3u8 {
        e.precommits.insert(
            id,
            Vote {
                vote_type: VoteType::Precommit,
                height: start,
                round: far,
                block_hash: [0u8; 32],
                validator: id,
            },
        );
    }
    e.step = ConsensusStep::Precommit;
    e.try_commit();
    assert_eq!(e.round, far + 1, "the next round starts after a nil quorum");
}

// --- Block pacing ---------------------------------------------------------

#[test]
fn paced_blocks_come_at_the_interval_not_as_fast_as_votes_travel() {
    let mut sim = Sim::new(5, quiet());
    for engine in &mut sim.engines {
        engine.set_min_block_ticks(3);
    }
    sim.start();
    // Two virtual minutes. Three ticks of two seconds means a block every four
    // to six seconds, so 20 to 30 blocks, and no round is ever lost to a
    // validator that gave up waiting for a slow proposer.
    sim.run_until(120_000);
    sim.assert_safe();
    let height = sim.min_finalized_height();
    assert!(
        (18..=31).contains(&height),
        "expected about one block per 4 to 6 seconds, got {height} blocks in 120 s"
    );
    assert!(
        sim.engines.iter().all(|e| e.round == 0),
        "a paced chain should not need extra rounds"
    );
}

#[test]
fn a_paced_proposer_stays_quiet_until_the_interval_is_up_and_then_proposes() {
    let mut engines: Vec<ConsensusEngine> = (0..4)
        .map(|v| {
            let (state, genesis) = qubit_core::dev_genesis();
            ConsensusEngine::with_dev_genesis(v, state, &genesis)
        })
        .collect();
    for engine in &mut engines {
        engine.set_min_block_ticks(3);
    }
    let proposes = |events: &[ConsensusEvent]| {
        events
            .iter()
            .any(|e| matches!(e, ConsensusEvent::Broadcast(ConsensusMessage::Proposal(_))))
    };
    for engine in &mut engines {
        assert!(!proposes(&engine.start_height(1)), "no proposal at once");
    }
    let proposer = engines
        .iter()
        .position(ConsensusEngine::is_current_proposer)
        .expect("someone proposes");
    let engine = &mut engines[proposer];
    assert!(!proposes(&engine.periodic_tick()), "tick 1");
    assert!(!proposes(&engine.periodic_tick()), "tick 2");
    assert!(proposes(&engine.periodic_tick()), "tick 3 releases it");
}

#[test]
fn an_unpaced_proposer_proposes_at_once() {
    let (state, genesis) = qubit_core::dev_genesis();
    let mut engines: Vec<ConsensusEngine> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();
    let any_at_once = engines.iter_mut().any(|e| {
        e.start_height(1)
            .iter()
            .any(|ev| matches!(ev, ConsensusEvent::Broadcast(ConsensusMessage::Proposal(_))))
    });
    assert!(any_at_once);
}
