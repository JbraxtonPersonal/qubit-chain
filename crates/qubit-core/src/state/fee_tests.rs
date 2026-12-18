//! Fees against the state machine: what a transaction pays, who gets it, and
//! what is destroyed.

use super::*;
use crate::fees::FeeParams;
use crate::genesis::{dev_genesis, dev_keypair};
use crate::transaction::Transaction;
use qubit_crypto::DsaKeypair;

const V1: u32 = 1;
const V2: u32 = STAKING_VERSION;
const BASE: Amount = 100;

fn ctx(version: u32, proposer: Option<Address>) -> TxContext {
    TxContext {
        height: 5,
        protocol_version: version,
        proposer,
    }
}

fn state() -> StateMachine {
    let (mut sm, _) = dev_genesis();
    sm = sm.with_staking_params(StakingParams {
        fee: FeeParams {
            min_base_fee: BASE,
            ..FeeParams::MAINLINE
        },
        ..StakingParams::MAINLINE
    });
    sm.base_fee = BASE;
    sm
}

fn pays(
    kp: &DsaKeypair,
    nonce: u64,
    value: Amount,
    fee_cap: Amount,
    tip: Amount,
) -> SignedTransaction {
    let mut tx = Transaction::transfer(kp.public.0, Address([7u8; 32]), value, nonce);
    tx.fee_cap = fee_cap;
    tx.tip = tip;
    let sig = kp.sign(&tx.signing_bytes(&crate::genesis::dev_chain_id()));
    SignedTransaction {
        tx,
        signature: sig.0,
    }
}

fn balance(sm: &StateMachine, addr: &Address) -> Amount {
    sm.account(addr).map_or(0, |a| a.balance)
}

#[test]
fn the_base_fee_is_burned_and_the_tip_goes_to_the_proposer() {
    let mut sm = state();
    let kp = dev_keypair(0);
    let sender = Address::from_public_key(&kp.public.0);
    let proposer = Address([9u8; 32]);
    let (before, supply) = (balance(&sm, &sender), sm.total_supply().unwrap());

    sm.apply_transaction(&pays(&kp, 0, 1_000, 150, 30), ctx(V2, Some(proposer)))
        .unwrap();

    assert_eq!(balance(&sm, &sender), before - 1_000 - BASE - 30);
    assert_eq!(balance(&sm, &proposer), 30);
    assert_eq!(balance(&sm, &Address([7u8; 32])), 1_000);
    assert_eq!(
        sm.total_supply().unwrap(),
        supply - BASE,
        "only the base fee leaves the supply"
    );
}

#[test]
fn the_tip_is_trimmed_so_the_total_never_passes_the_cap() {
    let mut sm = state();
    let kp = dev_keypair(0);
    let proposer = Address([9u8; 32]);
    sm.apply_transaction(&pays(&kp, 0, 1, 120, 50), ctx(V2, Some(proposer)))
        .unwrap();
    assert_eq!(balance(&sm, &proposer), 20, "cap 120 less base 100");
}

#[test]
fn a_cap_below_the_base_fee_is_refused_and_changes_nothing() {
    let mut sm = state();
    let kp = dev_keypair(0);
    let root = sm.state_root();
    let err = sm
        .apply_transaction(&pays(&kp, 0, 1, BASE - 1, 0), ctx(V2, None))
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::FeeCapBelowBaseFee {
            base_fee: BASE,
            fee_cap: BASE - 1
        }
    );
    assert_eq!(sm.state_root(), root);
}

#[test]
fn a_sender_must_afford_the_fee_as_well_as_the_value() {
    let mut sm = state();
    let kp = dev_keypair(0);
    let sender = Address::from_public_key(&kp.public.0);
    let have = balance(&sm, &sender);
    // The value alone fits; the value plus the base fee does not.
    let err = sm
        .apply_transaction(&pays(&kp, 0, have, BASE, 0), ctx(V2, None))
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::InsufficientBalance {
            have,
            need: have + BASE
        }
    );
}

#[test]
fn before_fees_exist_a_transaction_that_offers_one_is_refused() {
    let mut sm = state();
    let kp = dev_keypair(0);
    assert_eq!(
        sm.apply_transaction(&pays(&kp, 0, 1, 10, 0), ctx(V1, None)),
        Err(CoreError::FeesNotActive)
    );
    assert_eq!(
        sm.apply_transaction(&pays(&kp, 0, 1, 0, 5), ctx(V1, None)),
        Err(CoreError::FeesNotActive)
    );
    sm.apply_transaction(&pays(&kp, 0, 1, 0, 0), ctx(V1, None))
        .expect("a fee-free transaction is fine before version 2");
}

#[test]
fn the_fee_is_part_of_what_the_sender_signs() {
    let kp = dev_keypair(0);
    let cheap = pays(&kp, 0, 1, 100, 0);
    let mut dear = cheap.clone();
    dear.tx.tip = 1_000_000;
    // Same signature, higher tip: must not verify.
    assert!(cheap.verify(&crate::genesis::dev_chain_id()));
    assert!(!dear.verify(&crate::genesis::dev_chain_id()));
}

#[test]
fn the_base_fee_is_committed_in_the_root() {
    let mut a = state();
    let b = state();
    assert_eq!(a.state_root(), b.state_root());
    a.base_fee += 1;
    assert_ne!(a.state_root(), b.state_root());
}

#[test]
fn staking_starts_on_the_flat_minimum() {
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(StakingParams {
        fee: FeeParams {
            min_base_fee: 42,
            ..FeeParams::MAINLINE
        },
        ..StakingParams::MAINLINE
    });
    assert_eq!(sm.base_fee(), 0, "no fee while staking does not exist");
    sm.settle_staking(0, V1).unwrap_or(());
    sm.activate_staking(1).unwrap();
    assert_eq!(sm.base_fee(), 42);
}
