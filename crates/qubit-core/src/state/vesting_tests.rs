//! Locked allocations against the state machine: what counts as supply, when
//! coins unlock, and what the locked ones earn.

use super::*;
use crate::fees::FeeParams;
use crate::genesis::dev_genesis;
use crate::vesting::Grant;
use qubit_crypto::{DSA_PUBKEY_LEN, KEM_PUBKEY_LEN};

const V1: u32 = 1;
const V2: u32 = STAKING_VERSION;
const EPOCH: u64 = 10;
const STAKE: Amount = 1_000_000_000_000;
const OWNER: Address = Address([5u8; 32]);

fn key(n: u8) -> [u8; DSA_PUBKEY_LEN] {
    [n; DSA_PUBKEY_LEN]
}

/// Two validators with a large stake each, short epochs, and `grants`.
fn state_with(grants: Vec<Grant>) -> StateMachine {
    let (sm, _) = dev_genesis();
    let mut sm = sm
        .with_staking_params(StakingParams {
            epoch_blocks: EPOCH,
            max_active: 4,
            min_bond_divisor: Amount::MAX,
            fee: FeeParams::FREE,
            ..StakingParams::MAINLINE
        })
        .with_grants(grants)
        .unwrap();
    for n in [1u8, 2] {
        sm.registry
            .bond(&key(n), &[n; KEM_PUBKEY_LEN], STAKE, 1)
            .unwrap();
    }
    sm
}

fn owner_balance(sm: &StateMachine) -> Amount {
    sm.account(&OWNER).map_or(0, |a| a.balance)
}

#[test]
fn locked_coins_are_part_of_the_supply_and_unlocking_does_not_change_it() {
    let mut sm = state_with(vec![Grant::new(OWNER, 1_000, 0, 5, 100, false)]);
    let supply = sm.total_supply().unwrap();
    let plain = state_with(vec![]).total_supply().unwrap();
    assert_eq!(supply, plain + 1_000, "the grant counts while locked");

    sm.settle_staking(55, V2).unwrap();
    assert_eq!(owner_balance(&sm), 500, "half the schedule has run");
    assert_eq!(
        sm.total_supply().unwrap(),
        supply,
        "moving coins is not minting"
    );
}

#[test]
fn a_grant_unlocks_every_block_and_ends_at_its_total() {
    let mut sm = state_with(vec![Grant::new(OWNER, 1_000, 100, 10, 100, false)]);
    sm.settle_staking(9, V2).unwrap();
    assert_eq!(owner_balance(&sm), 0, "before the start");
    sm.settle_staking(10, V2).unwrap();
    assert_eq!(owner_balance(&sm), 100, "the opening tranche");
    sm.settle_staking(60, V2).unwrap();
    assert_eq!(owner_balance(&sm), 100 + 450);
    sm.settle_staking(110, V2).unwrap();
    assert_eq!(owner_balance(&sm), 1_000);
    sm.settle_staking(500, V2).unwrap();
    assert_eq!(owner_balance(&sm), 1_000, "never more than the total");
    assert_eq!(sm.grants()[0].locked(), 0);
}

#[test]
fn nothing_unlocks_before_staking_rules_exist() {
    let mut sm = state_with(vec![Grant::new(OWNER, 1_000, 0, 0, 100, false)]);
    sm.settle_staking(50, V1).unwrap();
    assert_eq!(owner_balance(&sm), 0);
}

#[test]
fn the_unlocked_part_is_in_the_root() {
    let mut sm = state_with(vec![Grant::new(OWNER, 1_000, 0, 0, 100, false)]);
    let before = sm.state_root();
    sm.settle_staking(50, V2).unwrap();
    assert_ne!(sm.state_root(), before);
}

#[test]
fn a_grant_that_earns_shares_in_each_epoch_s_issuance_and_one_that_does_not_does_not() {
    // Locked stake equal to the two validators together, so an earning grant
    // would take half the payout.
    let earning = Grant::new(OWNER, 2 * STAKE, 0, 1_000_000, 100, true);
    let silent = Grant::new(OWNER, 2 * STAKE, 0, 1_000_000, 100, false);

    let mut with = state_with(vec![earning]);
    let mut without = state_with(vec![silent]);
    for sm in [&mut with, &mut without] {
        sm.settle_staking(EPOCH, V2).unwrap(); // seats the set; nobody paid yet
        sm.settle_staking(2 * EPOCH, V2).unwrap();
    }
    let paid = |sm: &StateMachine, n: u8| {
        sm.account(&Address::from_public_key(&key(n)))
            .map_or(0, |a| a.balance)
    };
    assert_eq!(
        owner_balance(&without),
        0,
        "a non-earning grant earns nothing"
    );
    assert!(owner_balance(&with) > 0);
    // Equal locked and voting stake: the grant takes half, the validators
    // share the other half.
    let validators = paid(&with, 1) + paid(&with, 2);
    assert!(owner_balance(&with).abs_diff(validators) <= 3);
    // The rate follows voting stake only, so the same coins are minted either way.
    let minted_with = owner_balance(&with) + validators;
    let minted_without = paid(&without, 1) + paid(&without, 2);
    assert!(
        minted_with.abs_diff(minted_without) <= 3,
        "{minted_with} vs {minted_without}"
    );
}

#[test]
fn earning_stops_for_the_part_that_has_unlocked() {
    let mut sm = state_with(vec![Grant::new(OWNER, 2 * STAKE, 0, 0, 1, true)]);
    sm.settle_staking(EPOCH, V2).unwrap();
    assert_eq!(
        sm.grants()[0].locked(),
        0,
        "fully unlocked by the first boundary"
    );
    let at_unlock = owner_balance(&sm);
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    assert_eq!(
        owner_balance(&sm),
        at_unlock,
        "nothing locked, nothing earned"
    );
}

#[test]
fn a_grant_whose_numbers_cannot_run_is_refused() {
    let (sm, _) = dev_genesis();
    assert!(sm
        .clone()
        .with_grants(vec![Grant::new(OWNER, 10, 11, 0, 5, false)])
        .is_err());
    assert!(sm
        .with_grants(vec![
            Grant::new(OWNER, Amount::MAX, 0, 0, 5, false),
            Grant::new(OWNER, 1, 0, 0, 5, false),
        ])
        .is_err());
}

// ---- locked stake that votes ----

mod locked_stake {
    use super::*;
    use crate::genesis::dev_keypair;
    use crate::transaction::{SignedTransaction, Transaction};
    use crate::vesting::{LockedValidator, StakeVest};

    const LOCKED: Amount = 1_000_000;
    const START: u64 = 100;
    const DURATION: u64 = 1_000;

    fn locked_validator() -> (StateMachine, qubit_crypto::DsaKeypair) {
        let kp = dev_keypair(3);
        let (sm, _) = dev_genesis();
        let sm = sm
            .with_staking_params(StakingParams {
                epoch_blocks: EPOCH,
                max_active: 4,
                min_bond_divisor: Amount::MAX,
                fee: FeeParams::FREE,
                ..StakingParams::MAINLINE
            })
            .with_locked_validators(&[LockedValidator {
                key: kp.public.0,
                kem_key: [3u8; KEM_PUBKEY_LEN],
                amount: LOCKED,
                vest: StakeVest {
                    total: LOCKED,
                    start_height: START,
                    duration_blocks: DURATION,
                },
            }])
            .unwrap();
        (sm, kp)
    }

    fn unbond(kp: &qubit_crypto::DsaKeypair, nonce: u64, amount: Amount) -> SignedTransaction {
        let tx = Transaction {
            sender: kp.public.0,
            nonce,
            fee_cap: 0,
            tip: 0,
            body: TxBody::BeginUnbond { amount },
        };
        let sig = kp.sign(&tx.signing_bytes(&crate::genesis::dev_chain_id()));
        SignedTransaction {
            tx,
            signature: sig.0,
        }
    }

    fn ctx(height: u64) -> TxContext {
        TxContext {
            height,
            protocol_version: V2,
            proposer: None,
        }
    }

    #[test]
    fn locked_stake_gets_a_seat_and_full_voting_power() {
        let (mut sm, kp) = locked_validator();
        sm.settle_staking(EPOCH, V2).unwrap();
        let set = sm.active_sets().last().unwrap();
        let member = &set.members[set.position_of(&kp.public.0).unwrap()];
        assert_eq!(member.power, LOCKED, "locked stake votes in full");
    }

    #[test]
    fn locked_stake_cannot_be_withdrawn_until_it_unlocks() {
        let (mut sm, kp) = locked_validator();
        let root = sm.state_root();
        // Nothing has unlocked at the start.
        let err = sm
            .apply_transaction(&unbond(&kp, 0, 1), ctx(START))
            .unwrap_err();
        assert_eq!(
            err,
            CoreError::Staking(crate::registry::StakingError::StillLocked {
                withdrawable: 0,
                asked: 1
            })
        );
        assert_eq!(
            sm.state_root(),
            root,
            "a refused withdrawal changes nothing"
        );

        // Half way, half can go.
        let half = START + DURATION / 2;
        assert!(sm
            .apply_transaction(&unbond(&kp, 0, LOCKED / 2 + 1), ctx(half))
            .is_err());
        sm.apply_transaction(&unbond(&kp, 0, LOCKED / 2), ctx(half))
            .unwrap();
        assert_eq!(sm.registry().get(&kp.public.0).unwrap().bonded, LOCKED / 2);

        // The rest stays locked until the end, then it is free.
        assert!(sm.apply_transaction(&unbond(&kp, 1, 1), ctx(half)).is_err());
        sm.apply_transaction(&unbond(&kp, 1, LOCKED / 2), ctx(START + DURATION))
            .unwrap();
    }

    #[test]
    fn slashing_can_leave_nothing_withdrawable_but_never_more_than_is_bonded() {
        let (mut sm, kp) = locked_validator();
        sm.registry.slash(&kp.public.0, 5_000).unwrap(); // half burned
        let held = sm.registry().get(&kp.public.0).unwrap().bonded;
        assert_eq!(held, LOCKED / 2);
        assert_eq!(sm.registry().withdrawable(&kp.public.0, START), 0);
        // After the lock lifts everything left can go.
        assert_eq!(
            sm.registry().withdrawable(&kp.public.0, START + DURATION),
            held
        );
    }

    #[test]
    fn the_lock_is_part_of_the_root() {
        let (a, _) = locked_validator();
        let (mut b, kp) = locked_validator();
        assert_eq!(a.state_root(), b.state_root());
        b.registry.begin_unbond(&kp.public.0, 1, 10).unwrap();
        assert_ne!(a.state_root(), b.state_root());
    }
}
