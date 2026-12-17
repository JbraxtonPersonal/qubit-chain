//! The engine finds its own seat by public key at every height, and reads
//! thresholds from the validators of that height.

use super::*;
use qubit_core::active_set::{ActiveSet, Member};
use qubit_core::protocol::ProtocolSchedule;
use qubit_core::validator_keys::dev_validator_keypair;
use qubit_core::{dev_genesis, ValidatorSetKeys};
use qubit_crypto::DsaKeypair;

/// First height of the staking era in these tests.
const STAKING_FROM: u64 = 5;

fn keypair(n: u8) -> DsaKeypair {
    // Seeds 4 and up are not among the four genesis validators.
    dev_validator_keypair(n)
}

fn set_of(start_height: u64, stakes: &[(u8, u128)]) -> ActiveSet {
    let mut members: Vec<Member> = stakes
        .iter()
        .map(|(n, power)| Member {
            key: keypair(*n).public.0,
            power: *power,
        })
        .collect();
    members.sort_by(|a, b| a.key.cmp(&b.key));
    ActiveSet {
        start_height,
        members,
    }
}

fn staking_state(sets: Vec<ActiveSet>) -> StateMachine {
    let (genesis_state, _) = dev_genesis();
    let mut snapshot = genesis_state.export_snapshot();
    snapshot.protocol = ProtocolSchedule::new(vec![(0, 1), (STAKING_FROM, 2)]).unwrap();
    snapshot.active_sets = sets;
    StateMachine::from_snapshot(ValidatorSetKeys::dev_derived(), snapshot).unwrap()
}

fn engine_for(key: u8, state: StateMachine) -> ConsensusEngine {
    ConsensusEngine::new(0, state, keypair(key), ValidatorSetKeys::dev_derived())
}

#[test]
fn a_node_finds_its_seat_by_key_not_by_its_configured_number() {
    let set = set_of(STAKING_FROM + 1, &[(4, 100), (5, 100), (6, 100), (7, 100)]);
    let expected = set
        .members
        .iter()
        .position(|m| m.key == keypair(6).public.0)
        .unwrap() as ValidatorId;
    let mut engine = engine_for(6, staking_state(vec![set]));
    engine.start_height(STAKING_FROM + 2);
    assert!(engine.is_member());
    assert_eq!(engine.validator_id(), expected);
}

#[test]
fn a_node_outside_the_set_follows_but_does_not_vote_or_propose() {
    let set = set_of(STAKING_FROM + 1, &[(4, 100), (5, 100), (6, 100), (7, 100)]);
    let mut engine = engine_for(1, staking_state(vec![set]));
    engine.start_height(STAKING_FROM + 2);
    assert!(!engine.is_member());
    assert!(!engine.is_current_proposer());
    assert!(engine.cast_prevote().is_empty());
    assert!(engine.cast_precommit([7u8; 32]).is_empty());
}

#[test]
fn thresholds_follow_the_weights_of_the_height() {
    // One validator with 70% of the weight, three with 10% each.
    let set = set_of(STAKING_FROM + 1, &[(4, 700), (5, 100), (6, 100), (7, 100)]);
    let mut engine = engine_for(4, staking_state(vec![set]));
    engine.start_height(STAKING_FROM + 2);
    assert_eq!(
        engine.effective_quorum(),
        667,
        "just over two thirds of 1000"
    );
}

#[test]
fn the_seat_follows_the_epoch() {
    let first = set_of(STAKING_FROM + 1, &[(4, 100), (5, 100), (6, 100), (7, 100)]);
    let second = set_of(STAKING_FROM + 11, &[(5, 100), (6, 100), (7, 100)]);
    let mut engine = engine_for(4, staking_state(vec![first, second]));

    engine.start_height(STAKING_FROM + 3);
    assert!(engine.is_member(), "validator 4 sits in the first epoch");

    engine.absent_validators.insert(1);
    engine.start_height(STAKING_FROM + 12);
    assert!(!engine.is_member(), "and has left by the second");
    assert!(
        engine.absent_validators.is_empty(),
        "absence recorded against old numbers must not carry into a new set"
    );
}

#[test]
fn before_staking_the_configured_number_is_what_counts() {
    let (state, _) = dev_genesis();
    let mut engine = ConsensusEngine::new(
        2,
        state,
        dev_validator_keypair(2),
        ValidatorSetKeys::dev_derived(),
    );
    engine.start_height(1);
    assert!(engine.is_member());
    assert_eq!(engine.validator_id(), 2);
}

#[test]
fn a_late_precommit_across_an_epoch_boundary_is_read_against_the_old_set() {
    use qubit_core::consensus_signing::vote_signing_bytes;
    use qubit_core::{SignedVote, Vote, VoteType};

    let first = set_of(STAKING_FROM + 1, &[(4, 100), (5, 100), (6, 100), (7, 100)]);
    let second = set_of(STAKING_FROM + 11, &[(5, 100), (6, 100), (7, 100)]);
    let boundary = STAKING_FROM + 10; // last block of the first epoch
    let mut engine = engine_for(5, staking_state(vec![first.clone(), second]));

    // The engine has just finalized the last block of epoch one and moved on.
    engine.start_height(boundary + 1);
    engine.finalized_height = boundary;
    engine.last_finalized_hash = [8u8; 32];
    let precommit = |kp: &DsaKeypair| {
        let id = first
            .members
            .iter()
            .position(|m| m.key == kp.public.0)
            .unwrap() as ValidatorId;
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height: boundary,
            round: 0,
            block_hash: [8u8; 32],
            validator: id,
        };
        let sig = kp.sign(&vote_signing_bytes(engine.state.chain_id(), &vote));
        SignedVote {
            vote,
            signature: sig.0,
        }
    };
    engine.last_commit = vec![precommit(&keypair(5))];

    // Validator 4 has left the set since, but it signed this block in the old one.
    let late = precommit(&keypair(4));
    engine.handle_vote(late);
    assert_eq!(
        engine.last_commit.len(),
        2,
        "counted as present for that block"
    );
}

#[test]
fn proposers_are_drawn_by_weight_under_staking_and_take_turns_before() {
    let set = set_of(STAKING_FROM + 1, &[(4, 700), (5, 100), (6, 100), (7, 100)]);
    let mut engine = engine_for(4, staking_state(vec![set]));
    engine.start_height(STAKING_FROM + 2);
    let drawn = engine
        .view
        .weighted_proposer(engine.state.chain_id(), engine.height, engine.round);
    assert_eq!(engine.proposer_now(), drawn);

    // Before staking, plain turns: height + round, modulo the count.
    let (state, _) = dev_genesis();
    let mut old = ConsensusEngine::new(
        0,
        state,
        dev_validator_keypair(0),
        ValidatorSetKeys::dev_derived(),
    );
    old.start_height(3);
    assert_eq!(old.proposer_now(), (3 % 4) as ValidatorId);
}
