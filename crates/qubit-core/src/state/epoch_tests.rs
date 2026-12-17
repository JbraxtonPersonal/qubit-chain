//! The epoch boundary against the state machine: when it runs, what it
//! records, and what the state remembers afterwards.

use super::*;
use crate::genesis::dev_genesis;
use crate::registry::ValidatorStatus;
use qubit_crypto::{DSA_PUBKEY_LEN, KEM_PUBKEY_LEN};

const V1: u32 = 1;
const V2: u32 = STAKING_VERSION;
const EPOCH: u64 = 10;

fn key(n: u8) -> [u8; DSA_PUBKEY_LEN] {
    [n; DSA_PUBKEY_LEN]
}

/// A state with short epochs and `stakes` already bonded in the registry.
fn state_with(stakes: &[(u8, Amount)]) -> StateMachine {
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(StakingParams {
        epoch_blocks: EPOCH,
        max_active: 4,
        // A floor of 1, so the small stakes below are all eligible.
        min_bond_divisor: Amount::MAX,
        ..StakingParams::MAINLINE
    });
    for (n, stake) in stakes {
        sm.registry
            .bond(&key(*n), &[*n; KEM_PUBKEY_LEN], *stake, 1)
            .unwrap();
    }
    sm
}

fn members(sm: &StateMachine) -> Vec<u8> {
    sm.active_sets()
        .last()
        .map(|s| s.members.iter().map(|m| m.key[0]).collect())
        .unwrap_or_default()
}

#[test]
fn nothing_happens_off_the_boundary_or_before_staking_exists() {
    let mut sm = state_with(&[(1, 100), (2, 100)]);
    let root = sm.state_root();
    sm.settle_staking(EPOCH - 1, V2).unwrap();
    assert_eq!(sm.state_root(), root, "mid-epoch: no change");
    sm.settle_staking(EPOCH, V1).unwrap();
    assert_eq!(sm.state_root(), root, "version 1: staking does not exist");
    assert!(sm.active_sets().is_empty());
}

#[test]
fn the_boundary_picks_the_set_and_it_starts_one_block_later() {
    let mut sm = state_with(&[(1, 100), (2, 200), (3, 50)]);
    sm.settle_staking(EPOCH, V2).unwrap();
    assert_eq!(members(&sm), vec![1, 2, 3]);
    let set = sm.active_set_at(EPOCH + 1).unwrap();
    assert_eq!(set.start_height, EPOCH + 1);
    assert!(
        sm.active_set_at(EPOCH).is_none(),
        "the block that ends the epoch is not run by the new set"
    );
}

#[test]
fn statuses_follow_the_set_and_a_jailed_validator_stays_jailed() {
    let mut sm = state_with(&[(1, 100), (2, 90), (3, 80), (4, 70), (5, 60), (6, 50)]);
    sm.registry.jail(&key(6), 1_000).unwrap();
    sm.settle_staking(EPOCH, V2).unwrap();
    let status = |n: u8| sm.registry().get(&key(n)).unwrap().status;
    assert_eq!(status(1), ValidatorStatus::Active);
    assert_eq!(status(4), ValidatorStatus::Active);
    assert_eq!(status(5), ValidatorStatus::Pending, "fifth place of four");
    assert_eq!(status(6), ValidatorStatus::Jailed);
}

#[test]
fn only_the_last_two_sets_are_kept_and_lookup_finds_the_right_one() {
    let mut sm = state_with(&[(1, 100), (2, 100)]);
    for epoch in 1..=3u64 {
        sm.settle_staking(epoch * EPOCH, V2).unwrap();
    }
    assert_eq!(sm.active_sets().len(), ACTIVE_SET_HISTORY);
    assert_eq!(sm.active_sets()[0].start_height, 2 * EPOCH + 1);
    assert_eq!(sm.active_sets()[1].start_height, 3 * EPOCH + 1);
    assert_eq!(
        sm.active_set_at(3 * EPOCH + 5).unwrap().start_height,
        3 * EPOCH + 1
    );
    assert_eq!(
        sm.active_set_at(2 * EPOCH + 5).unwrap().start_height,
        2 * EPOCH + 1
    );
    assert!(
        sm.active_set_at(EPOCH).is_none(),
        "older than the history kept"
    );
}

#[test]
fn a_new_joiner_waits_for_the_change_limit_across_boundaries() {
    let mut sm = state_with(&[(1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, V2).unwrap();
    assert_eq!(members(&sm), vec![1, 2, 3]);

    // Two more arrive with 300 in force: only one third (100) may join.
    for n in [4u8, 5] {
        sm.registry
            .bond(&key(n), &[n; KEM_PUBKEY_LEN], 100, 1)
            .unwrap();
    }
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    assert_eq!(members(&sm), vec![1, 2, 3, 4]);
    // The set is full at four, so the fifth now has to outrank someone.
    sm.settle_staking(3 * EPOCH, V2).unwrap();
    assert_eq!(
        members(&sm),
        vec![1, 2, 3, 4],
        "equal stake does not displace"
    );
}

#[test]
fn a_validator_that_unbonds_everything_drops_out_at_the_next_boundary() {
    let mut sm = state_with(&[(1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, V2).unwrap();
    sm.registry.begin_unbond(&key(2), 100, 5_000).unwrap();
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    assert_eq!(members(&sm), vec![1, 3]);
}

#[test]
fn the_sets_are_part_of_the_root_and_the_snapshot() {
    let mut sm = state_with(&[(1, 100), (2, 100)]);
    let before = sm.state_root();
    sm.settle_staking(EPOCH, V2).unwrap();
    assert_ne!(sm.state_root(), before);

    let restored =
        StateMachine::from_snapshot(sm.validator_set().clone(), sm.export_snapshot()).unwrap();
    assert_eq!(restored.active_sets(), sm.active_sets());
    assert_eq!(restored.state_root(), sm.state_root());
}

#[test]
fn two_nodes_computing_the_same_boundary_agree() {
    let mut a = state_with(&[(1, 100), (2, 150), (3, 90), (4, 80), (5, 70)]);
    let mut b = state_with(&[(5, 70), (4, 80), (3, 90), (2, 150), (1, 100)]);
    for epoch in 1..=4u64 {
        a.settle_staking(epoch * EPOCH, V2).unwrap();
        b.settle_staking(epoch * EPOCH, V2).unwrap();
        assert_eq!(a.state_root(), b.state_root(), "epoch {epoch}");
    }
}
