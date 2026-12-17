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
#[ignore = "D4: halt/resume re-enters round 0 and re-signs"]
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
#[ignore = "D4: signed votes are memory-only, lost on restart"]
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
#[ignore = "D5: proposer-only finalization lets a crash fork the chain"]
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
#[ignore = "D5: a validator with a precommit quorum waits on the proposer forever"]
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
    out.commit_participants = votes.iter().fold(0u8, |m, &(v, _)| m | (1 << v));
    out
}

/// A certificate must be one round's quorum. This one stitches together
/// precommits cast in rounds 0, 3 and 7, which no single round ever produced.
#[test]
#[ignore = "D6: certificate verification does not check that precommits share a round"]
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
#[ignore = "D7: block hash includes the certificate subset"]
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
#[ignore = "D9: a single authenticated validator can pull a node into a later round"]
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
