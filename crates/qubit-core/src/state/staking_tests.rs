//! Staking transactions against the state machine: version gating, moving
//! coins in and out of the registry, and keeping the total supply fixed.

use super::*;
use crate::fees::FeeParams;
use crate::genesis::{dev_genesis, dev_keypair};
use crate::registry::ValidatorStatus;
use crate::transaction::Transaction;
use qubit_crypto::{DsaKeypair, KEM_PUBKEY_LEN};

const V1: u32 = 1;
const V2: u32 = STAKING_VERSION;

fn ctx(height: u64, version: u32) -> TxContext {
    TxContext {
        height,
        protocol_version: version,
        proposer: None,
    }
}

fn sign(kp: &DsaKeypair, nonce: u64, body: TxBody) -> SignedTransaction {
    let tx = Transaction {
        fee_cap: 0,
        tip: 0,
        sender: kp.public.0,
        nonce,
        body,
    };
    let sig = kp.sign(&tx.signing_bytes(&crate::genesis::dev_chain_id()));
    SignedTransaction {
        tx,
        signature: sig.0,
    }
}

fn bond(kp: &DsaKeypair, nonce: u64, amount: Amount) -> SignedTransaction {
    sign(
        kp,
        nonce,
        TxBody::Bond {
            kem_key: [9u8; KEM_PUBKEY_LEN],
            amount,
        },
    )
}

fn balance_of(sm: &StateMachine, kp: &DsaKeypair) -> Amount {
    sm.account(&Address::from_public_key(&kp.public.0))
        .map_or(0, |a| a.balance)
}

#[test]
fn staking_is_refused_until_the_version_that_introduces_it() {
    let (sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let amount = sm.min_bond().unwrap();
    for body in [
        TxBody::Bond {
            kem_key: [9u8; KEM_PUBKEY_LEN],
            amount,
        },
        TxBody::BeginUnbond { amount: 1 },
        TxBody::Unjail,
    ] {
        let tx = sign(&kp, 0, body);
        assert_eq!(
            sm.validate_transaction(&tx, ctx(5, V1)),
            Err(StakingError::NotActiveYet {
                needs_version: STAKING_VERSION,
                at_version: V1
            }
            .into())
        );
    }
}

#[test]
fn a_version_one_block_with_a_staking_transaction_is_rejected_and_changes_nothing() {
    let (mut sm, genesis) = dev_genesis();
    let kp = dev_keypair(0);
    let before = sm.state_root();
    let mut block = crate::block::Block {
        header: crate::block::BlockHeader {
            protocol_version: V1,
            height: 1,
            prev_hash: genesis.hash(),
            state_root: [0u8; 32],
            proposer: 0,
            timestamp: 1,
        },
        transactions: vec![bond(&kp, 0, sm.min_bond().unwrap())],
        evidence: vec![],
        last_commit_precommits: vec![],
        commit_participants: ValidatorBitmap::default(),
        commit_precommits: vec![],
    };
    block.header.state_root = [1u8; 32];
    // The proposal path runs the transactions without needing a finality
    // certificate, so it reaches the version check directly.
    assert!(matches!(
        sm.preview_state_root_after_proposal(&block),
        Err(CoreError::Staking(StakingError::NotActiveYet { .. }))
    ));
    assert!(sm.apply_block(&block).is_err());
    assert_eq!(sm.state_root(), before);
    assert!(sm.registry().is_empty());
}

#[test]
fn bonding_moves_coins_from_the_balance_into_the_registry() {
    let (mut sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let supply = sm.total_supply().unwrap();
    let amount = sm.min_bond().unwrap();
    let before = balance_of(&sm, &kp);

    sm.apply_transaction(&bond(&kp, 0, amount), ctx(5, V2))
        .unwrap();

    assert_eq!(balance_of(&sm, &kp), before - amount);
    let entry = sm.registry().get(&kp.public.0).unwrap();
    assert_eq!(entry.bonded, amount);
    assert_eq!(entry.status, ValidatorStatus::Pending);
    assert_eq!(
        sm.account(&Address::from_public_key(&kp.public.0))
            .unwrap()
            .nonce,
        1
    );
    assert_eq!(sm.total_supply(), Some(supply), "no coins created or lost");
}

#[test]
fn a_new_validator_below_the_minimum_is_refused() {
    let (mut sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let min = sm.min_bond().unwrap();
    let tx = bond(&kp, 0, min - 1);
    assert!(matches!(
        sm.apply_transaction(&tx, ctx(5, V2)),
        Err(CoreError::Staking(StakingError::BelowMinimumBond { .. }))
    ));
    assert!(sm.registry().is_empty());
    assert_eq!(
        sm.account(&Address::from_public_key(&kp.public.0))
            .unwrap()
            .nonce,
        0,
        "a refused transaction does not use up the nonce"
    );
}

#[test]
fn bonding_more_than_the_balance_is_refused() {
    let (sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let too_much = balance_of(&sm, &kp) + 1;
    assert!(matches!(
        sm.validate_transaction(&bond(&kp, 0, too_much), ctx(5, V2)),
        Err(CoreError::InsufficientBalance { .. })
    ));
}

#[test]
fn a_bond_cannot_be_replayed() {
    let (mut sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let tx = bond(&kp, 0, sm.min_bond().unwrap());
    sm.apply_transaction(&tx, ctx(5, V2)).unwrap();
    assert!(matches!(
        sm.apply_transaction(&tx, ctx(6, V2)),
        Err(CoreError::InvalidNonce { .. })
    ));
}

#[test]
fn unbonding_locks_the_coins_until_the_release_height_and_then_returns_them() {
    let params = StakingParams {
        unbonding_blocks: 100,
        fee: FeeParams::FREE,
        ..StakingParams::MAINLINE
    };
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(params);
    let kp = dev_keypair(0);
    let supply = sm.total_supply().unwrap();
    let amount = sm.min_bond().unwrap() * 3;
    let start = balance_of(&sm, &kp);

    sm.apply_transaction(&bond(&kp, 0, amount), ctx(5, V2))
        .unwrap();
    sm.apply_transaction(
        &sign(&kp, 1, TxBody::BeginUnbond { amount: amount / 3 }),
        ctx(10, V2),
    )
    .unwrap();

    let entry = sm.registry().get(&kp.public.0).unwrap();
    assert_eq!(entry.bonded, amount - amount / 3);
    assert_eq!(entry.unbonding[0].release_height, 110);
    assert_eq!(
        sm.total_supply(),
        Some(supply),
        "still counted while locked"
    );

    sm.release_matured_stake(109).unwrap();
    assert_eq!(balance_of(&sm, &kp), start - amount, "not yet");
    sm.release_matured_stake(110).unwrap();
    assert_eq!(balance_of(&sm, &kp), start - amount + amount / 3);
    assert!(sm
        .registry()
        .get(&kp.public.0)
        .unwrap()
        .unbonding
        .is_empty());
    assert_eq!(sm.total_supply(), Some(supply));
}

#[test]
fn unbonding_everything_and_collecting_it_removes_the_validator() {
    let params = StakingParams {
        unbonding_blocks: 10,
        fee: FeeParams::FREE,
        ..StakingParams::MAINLINE
    };
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(params);
    let kp = dev_keypair(0);
    let start = balance_of(&sm, &kp);
    let amount = sm.min_bond().unwrap();

    sm.apply_transaction(&bond(&kp, 0, amount), ctx(1, V2))
        .unwrap();
    sm.apply_transaction(&sign(&kp, 1, TxBody::BeginUnbond { amount }), ctx(2, V2))
        .unwrap();
    sm.release_matured_stake(12).unwrap();

    assert!(sm.registry().is_empty());
    assert_eq!(balance_of(&sm, &kp), start);
}

#[test]
fn only_a_registered_validator_can_unbond_or_unjail() {
    let (sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    assert!(matches!(
        sm.validate_transaction(&sign(&kp, 0, TxBody::BeginUnbond { amount: 1 }), ctx(5, V2)),
        Err(CoreError::Staking(StakingError::UnknownValidator))
    ));
    assert!(matches!(
        sm.validate_transaction(&sign(&kp, 0, TxBody::Unjail), ctx(5, V2)),
        Err(CoreError::Staking(StakingError::UnknownValidator))
    ));
}

#[test]
fn a_jailed_validator_can_unjail_only_after_the_sentence() {
    let (mut sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    sm.apply_transaction(&bond(&kp, 0, sm.min_bond().unwrap()), ctx(1, V2))
        .unwrap();
    sm.registry.jail(&kp.public.0, 50).unwrap();

    let unjail = sign(&kp, 1, TxBody::Unjail);
    assert!(matches!(
        sm.validate_transaction(&unjail, ctx(49, V2)),
        Err(CoreError::Staking(StakingError::JailNotOver { until: 50 }))
    ));
    sm.apply_transaction(&unjail, ctx(50, V2)).unwrap();
    assert_eq!(
        sm.registry().get(&kp.public.0).unwrap().status,
        ValidatorStatus::Pending
    );
}

#[test]
fn a_banned_key_cannot_bond_again() {
    let (mut sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let min = sm.min_bond().unwrap();
    sm.apply_transaction(&bond(&kp, 0, min), ctx(1, V2))
        .unwrap();
    sm.registry.ban(&kp.public.0).unwrap();
    assert!(matches!(
        sm.validate_transaction(&bond(&kp, 1, min), ctx(2, V2)),
        Err(CoreError::Staking(StakingError::Banned))
    ));
}

#[test]
fn the_minimum_bond_follows_the_supply() {
    let (mut sm, _) = dev_genesis();
    let before = sm.min_bond().unwrap();
    let addr = Address([77u8; 32]);
    sm.insert_account(addr, Account::new(sm.total_supply().unwrap() * 9));
    assert!(sm.min_bond().unwrap() > before);
}

#[test]
fn the_root_and_the_snapshot_carry_the_registry() {
    let (mut sm, _) = dev_genesis();
    let kp = dev_keypair(0);
    let before = sm.state_root();
    sm.apply_transaction(&bond(&kp, 0, sm.min_bond().unwrap()), ctx(1, V2))
        .unwrap();
    assert_ne!(sm.state_root(), before, "the root covers the registry");

    let restored =
        StateMachine::from_snapshot(sm.validator_set().clone(), sm.export_snapshot()).unwrap();
    assert_eq!(restored.registry(), sm.registry());
    assert_eq!(restored.state_root(), sm.state_root());
}

#[test]
fn two_registry_changes_that_differ_only_in_the_order_applied_give_one_root() {
    let (base, _) = dev_genesis();
    let a = dev_keypair(0);
    let b = dev_keypair(1);
    let min = base.min_bond().unwrap();

    let mut first = base.clone();
    first
        .apply_transaction(&bond(&a, 0, min), ctx(1, V2))
        .unwrap();
    first
        .apply_transaction(&bond(&b, 0, min), ctx(1, V2))
        .unwrap();
    let mut second = base.clone();
    second
        .apply_transaction(&bond(&b, 0, min), ctx(1, V2))
        .unwrap();
    second
        .apply_transaction(&bond(&a, 0, min), ctx(1, V2))
        .unwrap();
    assert_eq!(first.state_root(), second.state_root());
}
