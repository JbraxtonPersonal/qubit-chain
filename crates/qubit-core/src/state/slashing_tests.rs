//! Punishment under staking: double-signing is punished by key; downtime is
//! only counted (per epoch, on the registry entry) and costs nothing.

use super::*;
use crate::consensus_signing::vote_signing_bytes;
use crate::consensus_vote::{SignedVote, Vote, VoteType};
use crate::fees::FeeParams;
use crate::genesis::dev_genesis;
use crate::registry::ValidatorStatus;
use crate::validator_keys::dev_validator_keypair;
use qubit_crypto::{DsaKeypair, KEM_PUBKEY_LEN};

const V2: u32 = STAKING_VERSION;
const EPOCH: u64 = 10;
const STAKE: Amount = 1_000_000;

fn state_with_real_keys(count: usize) -> (StateMachine, Vec<DsaKeypair>) {
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(StakingParams {
        epoch_blocks: EPOCH,
        max_active: 4,
        // A floor of 1, so these small stakes are all eligible.
        min_bond_divisor: Amount::MAX,
        fee: FeeParams::FREE,
        ..StakingParams::MAINLINE
    });
    let kps: Vec<_> = (0..count as u8).map(dev_validator_keypair).collect();
    for (i, kp) in kps.iter().enumerate() {
        sm.registry
            .bond(&kp.public.0, &[i as u8; KEM_PUBKEY_LEN], STAKE, 1)
            .unwrap();
    }
    (sm, kps)
}

/// The same, with the first set formed (it starts at `EPOCH + 1`). Evidence has
/// to be about a height whose set is on record, so offences below happen at
/// `OFFENCE` and are applied in a block at `INCLUDED`.
fn state_with_set(count: usize) -> (StateMachine, Vec<DsaKeypair>) {
    let (mut sm, kps) = state_with_real_keys(count);
    sm.settle_staking(EPOCH, V2).unwrap();
    (sm, kps)
}

const OFFENCE: u64 = EPOCH + 2;
const INCLUDED: u64 = EPOCH + 4;

fn double_sign(sm: &StateMachine, kp: &DsaKeypair, height: u64) -> EquivocationEvidence {
    let mk = |hash: u8| {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height,
            round: 0,
            block_hash: [hash; 32],
            validator: 0,
        };
        let signature = kp.sign(&vote_signing_bytes(sm.chain_id(), &vote)).0;
        SignedVote { vote, signature }
    };
    EquivocationEvidence {
        signer: kp.public.0,
        vote_a: mk(1),
        vote_b: mk(2),
    }
}

#[test]
fn double_signing_burns_five_percent_of_bonded_and_unbonding_stake_and_bans() {
    let (mut sm, kps) = state_with_set(2);
    let key = kps[0].public.0;
    sm.registry.begin_unbond(&key, 400_000, 1_000).unwrap();
    let supply = sm.total_supply().unwrap();

    sm.apply_evidence(&[double_sign(&sm, &kps[0], OFFENCE)], INCLUDED, V2)
        .unwrap();

    let entry = sm.registry().get(&key).unwrap();
    assert_eq!(entry.bonded, 570_000, "5% of the 600,000 still bonded");
    assert_eq!(
        entry.unbonding[0].amount, 380_000,
        "and of what was leaving"
    );
    assert!(entry.banned);
    assert_eq!(
        sm.total_supply().unwrap(),
        supply - 50_000,
        "the slashed coins are burned, not moved"
    );
    assert_eq!(sm.registry().get(&kps[1].public.0).unwrap().bonded, STAKE);
}

#[test]
fn a_key_is_punished_once_however_much_evidence_there_is() {
    let (mut sm, kps) = state_with_set(1);
    let first = double_sign(&sm, &kps[0], OFFENCE);
    sm.apply_evidence(std::slice::from_ref(&first), INCLUDED, V2)
        .unwrap();
    let after_first = sm.registry().get(&kps[0].public.0).unwrap().bonded;
    let used = sm.state_root();

    // The same proof again, and a different offence by the now banned key:
    // both refused, so a banned key cannot make the state grow or be cut twice.
    assert!(sm.apply_evidence(&[first], INCLUDED, V2).is_err());
    assert!(sm
        .apply_evidence(&[double_sign(&sm, &kps[0], OFFENCE + 1)], INCLUDED, V2)
        .is_err());
    assert_eq!(sm.state_root(), used);
    assert_eq!(
        sm.registry().get(&kps[0].public.0).unwrap().bonded,
        after_first
    );
}

#[test]
fn evidence_against_a_key_with_no_stake_is_refused_and_not_remembered() {
    let (mut sm, _) = state_with_set(1);
    let stranger = dev_validator_keypair(7);
    let ev = double_sign(&sm, &stranger, OFFENCE);
    let root = sm.state_root();
    assert!(matches!(
        sm.apply_evidence(std::slice::from_ref(&ev), INCLUDED, V2),
        Err(CoreError::InvalidEvidence(_))
    ));
    assert_eq!(sm.state_root(), root);
    assert!(!sm.evidence_applied(&ev.evidence_hash()));
}

#[test]
fn evidence_about_a_height_that_has_not_finished_is_refused() {
    let (mut sm, kps) = state_with_set(1);
    // Votes for height 5 cannot be proof inside the block at height 5.
    assert!(sm
        .apply_evidence(&[double_sign(&sm, &kps[0], INCLUDED)], INCLUDED, V2)
        .is_err());
    assert!(sm
        .apply_evidence(&[double_sign(&sm, &kps[0], INCLUDED - 1)], INCLUDED, V2)
        .is_ok());
}

#[test]
fn evidence_still_works_after_the_validator_has_left_the_set_and_is_withdrawing() {
    let (mut sm, kps) = state_with_set(1);
    let key = kps[0].public.0;
    // It has left the active set and is withdrawing everything.
    sm.registry.begin_unbond(&key, STAKE, 1_000_000).unwrap();
    let ev = double_sign(&sm, &kps[0], OFFENCE);
    sm.apply_evidence(&[ev], INCLUDED, V2).unwrap();
    let entry = sm.registry().get(&key).unwrap();
    assert_eq!(entry.unbonding[0].amount, STAKE - STAKE / 20);
}

#[test]
fn evidence_older_than_the_sets_on_record_is_refused() {
    let (mut sm, kps) = state_with_set(1);
    let ev = double_sign(&sm, &kps[0], OFFENCE);
    // Two more epochs go by; the set the offence happened under is dropped.
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    sm.settle_staking(3 * EPOCH, V2).unwrap();
    let root = sm.state_root();
    let err = sm
        .apply_evidence(&[ev.clone()], 3 * EPOCH + 5, V2)
        .unwrap_err();
    assert!(format!("{err:?}").contains("too old"), "{err:?}");
    assert_eq!(sm.state_root(), root);
    assert!(!sm.evidence_applied(&ev.evidence_hash()));
}

#[test]
fn evidence_against_a_key_that_was_not_in_the_set_at_that_height_is_refused() {
    let (mut sm, _) = state_with_set(2);
    // Bonds after the set was formed, so it had no seat at OFFENCE.
    let latecomer = dev_validator_keypair(9);
    sm.registry
        .bond(&latecomer.public.0, &[9; KEM_PUBKEY_LEN], STAKE, 1)
        .unwrap();
    let ev = double_sign(&sm, &latecomer, OFFENCE);
    let root = sm.state_root();
    let err = sm.apply_evidence(&[ev], INCLUDED, V2).unwrap_err();
    assert!(
        format!("{err:?}").contains("not in the validator set"),
        "{err:?}"
    );
    assert_eq!(sm.state_root(), root);
    assert_eq!(
        sm.registry().get(&latecomer.public.0).unwrap().bonded,
        STAKE
    );
}

#[test]
fn bad_evidence_is_refused() {
    let (mut sm, kps) = state_with_set(1);
    // Signed by one key but claiming another.
    let mut forged = double_sign(&sm, &kps[0], OFFENCE);
    forged.signer = dev_validator_keypair(5).public.0;
    assert!(matches!(
        sm.apply_evidence(&[forged], INCLUDED, V2),
        Err(CoreError::InvalidEvidence(_))
    ));
    // Two votes for the same block are not a conflict.
    let mut same = double_sign(&sm, &kps[0], OFFENCE);
    same.vote_b = same.vote_a.clone();
    assert!(sm.apply_evidence(&[same], INCLUDED, V2).is_err());
}

#[test]
fn a_banned_key_cannot_bond_again_but_can_still_withdraw_what_is_left() {
    let (mut sm, kps) = state_with_set(1);
    let key = kps[0].public.0;
    sm.apply_evidence(&[double_sign(&sm, &kps[0], OFFENCE)], INCLUDED, V2)
        .unwrap();
    assert!(sm
        .registry
        .check_bond(&key, &[0; KEM_PUBKEY_LEN], 10, 1)
        .is_err());
    let left = sm.registry().get(&key).unwrap().bonded;
    sm.registry.begin_unbond(&key, left, 500).unwrap();
}

#[test]
fn a_banned_validator_is_left_out_of_the_next_set() {
    let (mut sm, kps) = state_with_real_keys(3);
    sm.settle_staking(EPOCH, V2).unwrap();
    sm.apply_evidence(&[double_sign(&sm, &kps[1], OFFENCE)], INCLUDED, V2)
        .unwrap();
    // It keeps its seat for the rest of the epoch: powers are fixed at the
    // boundary so nobody's weight changes in the middle of a round.
    assert_eq!(sm.active_set_at(EPOCH + 1).unwrap().members.len(), 3);
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    let next = sm.active_set_at(2 * EPOCH + 1).unwrap();
    assert_eq!(next.members.len(), 2);
    assert!(next.position_of(&kps[1].public.0).is_none());
}

/// Seats are in key order; `absent` lists the seats that did not sign.
fn commit_without(seats: usize, absent: &[usize]) -> ValidatorBitmap {
    let mut mask = ValidatorBitmap::empty(seats);
    for seat in (0..seats).filter(|s| !absent.contains(s)) {
        mask.set(seat);
    }
    mask
}

/// Run one epoch of downtime accounting for the set that starts at
/// `EPOCH + 1`, where `absent_for` blocks in a row lack `absent` seats'
/// signatures, then end the epoch.
fn run_epoch(sm: &mut StateMachine, absent: &[usize], absent_for: u64) {
    sm.settle_staking(EPOCH, V2).unwrap();
    let seats = sm.active_set_at(EPOCH + 1).unwrap().members.len();
    for (n, height) in (EPOCH + 2..=2 * EPOCH).enumerate() {
        let mask = if (n as u64) < absent_for {
            commit_without(seats, absent)
        } else {
            commit_without(seats, &[])
        };
        sm.account_downtime(&mask, height, V2).unwrap();
    }
    sm.settle_staking(2 * EPOCH, V2).unwrap();
}

#[test]
fn missing_most_of_an_epoch_costs_nothing_but_is_counted() {
    let (mut sm, kps) = state_with_real_keys(3);
    let key = kps[0].public.0;
    sm.settle_staking(EPOCH, V2).unwrap();
    let seat = sm
        .active_set_at(EPOCH + 1)
        .unwrap()
        .position_of(&key)
        .unwrap();
    let mut sm = state_with_real_keys(3).0;
    run_epoch(&mut sm, &[seat], EPOCH - 1);

    // A proposer shapes which votes a certificate shows, so absence is not
    // proof enough to burn stake or remove a seat.
    let entry = sm.registry().get(&key).unwrap();
    assert_eq!(entry.bonded, STAKE, "nothing burned");
    assert_ne!(entry.status, ValidatorStatus::Jailed);
    assert!(sm
        .active_set_at(2 * EPOCH + 1)
        .unwrap()
        .position_of(&key)
        .is_some());
    assert_eq!(entry.missed_blocks, 0, "a fresh window starts");
}

#[test]
fn missing_half_the_epoch_or_less_is_forgiven() {
    let (mut sm, kps) = state_with_real_keys(3);
    sm.settle_staking(EPOCH, V2).unwrap();
    let seat = sm
        .active_set_at(EPOCH + 1)
        .unwrap()
        .position_of(&kps[0].public.0)
        .unwrap();
    let mut sm = state_with_real_keys(3).0;
    run_epoch(&mut sm, &[seat], EPOCH / 2);
    let entry = sm.registry().get(&kps[0].public.0).unwrap();
    assert_eq!(entry.bonded, STAKE);
    assert_ne!(entry.status, ValidatorStatus::Jailed);
}

#[test]
fn the_commit_that_straddles_an_epoch_boundary_is_counted_for_nobody() {
    let (mut sm, _) = state_with_real_keys(3);
    sm.settle_staking(EPOCH, V2).unwrap();
    sm.settle_staking(2 * EPOCH, V2).unwrap();
    // The block after the boundary carries the commit of the boundary block,
    // which the old set signed. Nobody is counted absent for it.
    let root = sm.state_root();
    sm.account_downtime(&commit_without(3, &[0, 1, 2]), 2 * EPOCH + 1, V2)
        .unwrap();
    assert_eq!(sm.state_root(), root);
}

#[test]
fn counting_is_part_of_the_state_root() {
    let (mut sm, _) = state_with_real_keys(3);
    sm.settle_staking(EPOCH, V2).unwrap();
    let root = sm.state_root();
    sm.account_downtime(&commit_without(3, &[0]), EPOCH + 2, V2)
        .unwrap();
    assert_ne!(sm.state_root(), root);
}
