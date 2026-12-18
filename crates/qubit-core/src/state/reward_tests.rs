//! Who is paid at an epoch boundary, and on what.

use super::*;
use crate::fees::FeeParams;
use crate::genesis::dev_genesis;
use qubit_crypto::{DSA_PUBKEY_LEN, KEM_PUBKEY_LEN};

const V2: u32 = STAKING_VERSION;
const EPOCH: u64 = 10;
const STAKE: Amount = 1_000_000_000_000;

fn key(n: u8) -> [u8; DSA_PUBKEY_LEN] {
    [n; DSA_PUBKEY_LEN]
}

fn address(n: u8) -> Address {
    Address::from_public_key(&key(n))
}

fn balance(sm: &StateMachine, n: u8) -> Amount {
    sm.account(&address(n)).map_or(0, |a| a.balance)
}

fn two_validators() -> StateMachine {
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(StakingParams {
        epoch_blocks: EPOCH,
        max_active: 4,
        min_bond_divisor: Amount::MAX,
        fee: FeeParams::FREE,
        ..StakingParams::MAINLINE
    });
    for n in [1u8, 2] {
        sm.registry
            .bond(&key(n), &[n; KEM_PUBKEY_LEN], STAKE, 1)
            .unwrap();
    }
    sm
}

#[test]
fn a_top_up_just_before_the_boundary_earns_nothing_extra_for_that_epoch() {
    let mut sm = two_validators();
    sm.settle_staking(EPOCH, V2).unwrap();
    assert_eq!(
        balance(&sm, 1),
        0,
        "the first set was formed, nothing earned yet"
    );

    // Validator 1 doubles its bond in the last block of the epoch. Its voting
    // power for the epoch was fixed at the start, so it did not secure the
    // extra stake for any of it.
    sm.registry
        .bond(&key(1), &[1; KEM_PUBKEY_LEN], STAKE, 1)
        .unwrap();
    sm.settle_staking(2 * EPOCH, V2).unwrap();

    let (one, two) = (balance(&sm, 1), balance(&sm, 2));
    assert!(one > 0 && two > 0, "both were paid");
    assert_eq!(one, two, "equal power through the epoch, equal pay");
}

#[test]
fn stake_that_is_leaving_is_not_paid_even_if_power_is_kept_for_a_while() {
    let mut sm = two_validators();
    for n in [3u8, 4, 5, 6] {
        sm.registry
            .bond(&key(n), &[n; KEM_PUBKEY_LEN], STAKE, 1)
            .unwrap();
    }
    sm.settle_staking(EPOCH, V2).unwrap();
    // Validator 1 starts to leave with everything, but the exit budget keeps
    // part of its power for one more epoch. Only bonded stake is paid, and none
    // is bonded now.
    sm.registry.begin_unbond(&key(1), STAKE, 99_999).unwrap();
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    assert_eq!(balance(&sm, 1), 0, "unbonding stake earns nothing");
    assert!(balance(&sm, 2) > 0);
}
