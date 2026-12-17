//! Starting the open validator set on a running network: the last block before
//! staking converts the fixed validators, and a chain that never schedules
//! staking is left exactly as it was.

use super::*;
use crate::genesis::{dev_genesis, genesis_block};
use crate::protocol::ProtocolSchedule;
use crate::registry::ValidatorStatus;

const ACTIVATION: u64 = 7;

fn scheduled(first_staking_height: u64) -> StateMachine {
    let (sm, _) = dev_genesis();
    sm.with_protocol_schedule(
        ProtocolSchedule::new(vec![(0, 1), (first_staking_height, STAKING_VERSION)]).unwrap(),
    )
}

#[test]
fn the_block_before_staking_converts_the_genesis_validators() {
    let mut sm = scheduled(ACTIVATION);
    let supply = sm.total_supply().unwrap();
    let bonds: Vec<Amount> = (0..4)
        .map(|id| sm.validator_bonded_stake(id).unwrap())
        .collect();

    sm.settle_staking(ACTIVATION - 1, 1).unwrap();

    assert_eq!(sm.registry().len(), 4);
    assert_eq!(
        sm.total_supply().unwrap(),
        supply,
        "coins only change place"
    );
    for id in 0..4u8 {
        let key = sm.validator_set.dsa(id).0;
        let entry = sm.registry().get(&key).unwrap();
        assert_eq!(entry.bonded, bonds[id as usize]);
        assert_eq!(entry.kem_key, sm.validator_set.kem(id).0);
        assert_eq!(entry.status, ValidatorStatus::Active);
        assert_eq!(
            sm.validator_bonded_stake(id).unwrap(),
            bonds[id as usize],
            "the old list stays as a record and is not counted twice in the supply"
        );
    }
    let set = sm.active_set_at(ACTIVATION).unwrap();
    assert_eq!(set.start_height, ACTIVATION);
    assert_eq!(set.members.len(), 4);
    assert_eq!(set.total_power(), bonds.iter().sum::<Amount>());
    assert!(
        sm.active_set_at(ACTIVATION - 1).is_none(),
        "the old rules ran the block before"
    );
    // The first staking block reads its own validators from that set.
    assert_eq!(sm.view_at(ACTIVATION).len(), 4);
}

#[test]
fn only_that_one_block_converts() {
    let mut sm = scheduled(ACTIVATION);
    let before = sm.state_root();
    // Earlier version 1 blocks leave everything alone.
    for height in 1..ACTIVATION - 1 {
        sm.settle_staking(height, 1).unwrap();
    }
    assert_eq!(sm.state_root(), before);
    sm.settle_staking(ACTIVATION - 1, 1).unwrap();
    let converted = sm.state_root();
    assert_ne!(converted, before);
    // Staking blocks afterwards (off the epoch boundary) change nothing here.
    sm.settle_staking(ACTIVATION, STAKING_VERSION).unwrap();
    assert_eq!(sm.state_root(), converted);
}

#[test]
fn a_chain_that_never_schedules_staking_is_untouched() {
    let (mut sm, _) = dev_genesis();
    let before = sm.state_root();
    for height in 0..50 {
        sm.settle_staking(height, 1).unwrap();
    }
    assert_eq!(sm.state_root(), before);
    assert!(sm.registry().is_empty());
    assert!(sm.active_sets().is_empty());
}

#[test]
fn a_network_that_starts_on_staking_converts_in_the_genesis_block() {
    let (sm, _) = dev_genesis();
    let sm = sm.with_protocol_schedule(ProtocolSchedule::new(vec![(0, STAKING_VERSION)]).unwrap());
    let genesis = genesis_block(&sm);
    let mut node = sm.clone();
    // The block's root already includes the conversion, so a node applying it
    // lands on exactly the state the block commits to.
    node.apply_block(&genesis).unwrap();
    assert_eq!(node.registry().len(), 4);
    assert_eq!(node.active_set_at(1).unwrap().start_height, 1);
    assert_eq!(node.state_root(), genesis.header.state_root);
}

#[test]
fn a_handover_with_nobody_to_hand_over_to_is_refused() {
    let mut sm = scheduled(ACTIVATION);
    for id in 0..4u8 {
        sm.set_validator_bonded_stake(id, 0).unwrap();
    }
    assert!(sm.settle_staking(ACTIVATION - 1, 1).is_err());
}

#[test]
fn a_validator_slashed_to_nothing_is_not_carried_over() {
    let mut sm = scheduled(ACTIVATION);
    sm.set_validator_bonded_stake(3, 0).unwrap();
    sm.settle_staking(ACTIVATION - 1, 1).unwrap();
    assert_eq!(sm.registry().len(), 3);
    assert_eq!(sm.active_set_at(ACTIVATION).unwrap().members.len(), 3);
}
