//! Certificates and commits are read against the validators of their own
//! height: the epoch's active set under staking, never today's set.

use super::*;
use crate::block::{Block, BlockHeader};
use crate::consensus_signing::vote_signing_bytes;
use crate::consensus_vote::{SignedVote, Vote};
use crate::genesis::dev_genesis;
use crate::validator_keys::dev_validator_keypair;
use qubit_crypto::{DsaKeypair, KEM_PUBKEY_LEN};

const EPOCH: u64 = 10;

fn staking_params() -> StakingParams {
    StakingParams {
        epoch_blocks: EPOCH,
        max_active: 4,
        // A floor of 1, so small stakes are eligible.
        min_bond_divisor: Amount::MAX,
        ..StakingParams::MAINLINE
    }
}

/// Keys 0..8 stand in for validators; their stakes are given by `stakes`.
fn keypairs() -> Vec<DsaKeypair> {
    (0..8).map(dev_validator_keypair).collect()
}

fn bonded_state(stakes: &[(usize, Amount)]) -> (StateMachine, Vec<DsaKeypair>) {
    let (sm, _) = dev_genesis();
    let schedule = crate::protocol::ProtocolSchedule::new(vec![(0, 1), (5, 2)]).unwrap();
    let mut sm = sm
        .with_protocol_schedule(schedule)
        .with_staking_params(staking_params());
    let kps = keypairs();
    for (i, stake) in stakes {
        sm.registry
            .bond(&kps[*i].public.0, &[*i as u8; KEM_PUBKEY_LEN], *stake, 1)
            .unwrap();
    }
    (sm, kps)
}

fn block_at(height: u64) -> Block {
    Block {
        header: BlockHeader {
            protocol_version: 2,
            height,
            prev_hash: [3u8; 32],
            state_root: [0u8; 32],
            proposer: 0,
            timestamp: height,
        },
        transactions: vec![],
        evidence: vec![],
        last_commit_precommits: vec![],
        commit_participants: ValidatorBitmap::default(),
        commit_precommits: vec![],
    }
}

/// Sign precommits for `block` from the given keypairs, numbering each by its
/// place in `view`.
fn certify(sm: &StateMachine, block: &mut Block, signers: &[&DsaKeypair]) {
    let view = sm.view_at(block.header.height);
    let mut mask = ValidatorBitmap::empty(view.len());
    block.commit_precommits.clear();
    for kp in signers {
        let id = view.position_of(&kp.public.0).expect("signer is a member");
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height: block.header.height,
            round: 0,
            block_hash: block.proposal_hash(),
            validator: id,
        };
        let sig = kp.sign(&vote_signing_bytes(sm.chain_id(), &vote));
        block.commit_precommits.push(SignedVote {
            vote,
            signature: sig.0,
        });
        mask.set(id as usize);
    }
    block.commit_participants = mask;
}

#[test]
fn a_view_under_staking_is_the_epochs_active_set_with_its_powers() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let view = sm.view_at(EPOCH + 1);
    assert_eq!(view.len(), 4);
    assert_eq!(view.total_power(), 400);
    for kp in &kps[..4] {
        assert!(view.position_of(&kp.public.0).is_some());
    }
    assert!(view.position_of(&kps[5].public.0).is_none());
}

#[test]
fn before_the_first_set_exists_the_view_is_the_fixed_genesis_set() {
    let (sm, _) = bonded_state(&[(0, 100)]);
    let view = sm.view_at(7);
    assert_eq!(
        view.len(),
        sm.validator_count(),
        "the four genesis validators"
    );
}

#[test]
fn a_certificate_from_the_epochs_set_verifies() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let mut block = block_at(EPOCH + 3);
    certify(&sm, &mut block, &[&kps[0], &kps[1], &kps[2]]);
    sm.verify_commit_certificate(&block).unwrap();
}

#[test]
fn a_certificate_below_two_thirds_of_the_weight_is_refused() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let mut block = block_at(EPOCH + 3);
    certify(&sm, &mut block, &[&kps[0], &kps[1]]);
    assert!(matches!(
        sm.verify_commit_certificate(&block),
        Err(CoreError::InvalidCommitCertificate(_))
    ));
}

#[test]
fn weight_not_head_count_decides() {
    // One validator holds 70% of the weight in a set of four: it alone is a
    // quorum, and the other three together are not.
    let (mut sm, kps) = bonded_state(&[(0, 700), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let mut block = block_at(EPOCH + 3);
    certify(&sm, &mut block, &[&kps[0]]);
    sm.verify_commit_certificate(&block).unwrap();
    certify(&sm, &mut block, &[&kps[1], &kps[2], &kps[3]]);
    assert!(sm.verify_commit_certificate(&block).is_err());
}

#[test]
fn a_signature_from_someone_outside_the_epochs_set_is_refused() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100), (4, 50)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    // The set holds four, and the fifth validator (50) is not in it.
    assert_eq!(sm.view_at(EPOCH + 1).len(), 4);
    let mut block = block_at(EPOCH + 3);
    certify(&sm, &mut block, &[&kps[0], &kps[1], &kps[2]]);
    // Replace one signature with the outsider's, claiming the same number.
    let view = sm.view_at(EPOCH + 3);
    let id = view.position_of(&kps[2].public.0).unwrap();
    let vote = block.commit_precommits[2].vote.clone();
    assert_eq!(vote.validator, id);
    let forged = kps[4].sign(&vote_signing_bytes(sm.chain_id(), &vote));
    block.commit_precommits[2].signature = forged.0;
    assert!(matches!(
        sm.verify_commit_certificate(&block),
        Err(CoreError::InvalidCommitCertificate(_))
    ));
}

#[test]
fn an_old_certificate_still_verifies_after_the_set_has_changed() {
    // The reviewer's R3-04: a certificate must be read against the set that
    // signed it, not the set the chain has now.
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let mut old_block = block_at(EPOCH + 3);
    certify(&sm, &mut old_block, &[&kps[0], &kps[1], &kps[2]]);
    sm.verify_commit_certificate(&old_block).unwrap();

    // Validator 3 leaves and 4, with a little more stake (it must fit the one-third join limit), takes its place.
    sm.registry
        .begin_unbond(&kps[3].public.0, 100, 9_999)
        .unwrap();
    sm.registry
        .bond(&kps[4].public.0, &[4u8; KEM_PUBKEY_LEN], 120, 1)
        .unwrap();
    sm.settle_staking(2 * EPOCH, 2).unwrap();
    let new_view = sm.view_at(2 * EPOCH + 1);
    assert!(new_view.position_of(&kps[3].public.0).is_none());
    assert!(new_view.position_of(&kps[4].public.0).is_some());

    sm.verify_commit_certificate(&old_block)
        .expect("the old certificate is read against the old set");

    // And a certificate for a new-epoch block needs the new set's keys.
    let mut new_block = block_at(2 * EPOCH + 3);
    certify(&sm, &mut new_block, &[&kps[0], &kps[1], &kps[4]]);
    sm.verify_commit_certificate(&new_block).unwrap();
}

#[test]
fn the_previous_blocks_commit_is_read_against_the_previous_blocks_set() {
    // Block 2E+1 is the first of the new epoch; its last commit certifies block
    // 2E, which belongs to the old epoch and its old set.
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    sm.registry
        .begin_unbond(&kps[3].public.0, 100, 9_999)
        .unwrap();
    sm.registry
        .bond(&kps[4].public.0, &[4u8; KEM_PUBKEY_LEN], 120, 1)
        .unwrap();
    sm.settle_staking(2 * EPOCH, 2).unwrap();

    let parent_height = 2 * EPOCH;
    let mut block = block_at(parent_height + 1);
    block.header.prev_hash = [9u8; 32];
    // Signed by the old set, which included validator 3 and not 4.
    let old_view = sm.view_at(parent_height);
    assert!(old_view.position_of(&kps[3].public.0).is_some());
    for kp in [&kps[0], &kps[1], &kps[3]] {
        let id = old_view.position_of(&kp.public.0).unwrap();
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height: parent_height,
            round: 0,
            block_hash: block.header.prev_hash,
            validator: id,
        };
        let sig = kp.sign(&vote_signing_bytes(sm.chain_id(), &vote));
        block.last_commit_precommits.push(SignedVote {
            vote,
            signature: sig.0,
        });
    }
    let mask = sm.verify_last_commit(&block).unwrap();
    assert_eq!(
        mask.contains(0) as u8
            + mask.contains(1) as u8
            + mask.contains(2) as u8
            + mask.contains(3) as u8,
        3
    );
}

#[test]
fn evidence_is_refused_under_staking_and_downtime_counters_are_left_alone() {
    let (mut sm, _) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    let ev = {
        let kp = dev_validator_keypair(0);
        let mk = |hash: u8| {
            let vote = Vote {
                vote_type: VoteType::Prevote,
                height: 3,
                round: 0,
                block_hash: [hash; 32],
                validator: 0,
            };
            let sig = kp.sign(&vote_signing_bytes(sm.chain_id(), &vote));
            SignedVote {
                vote,
                signature: sig.0,
            }
        };
        crate::evidence::EquivocationEvidence {
            vote_a: mk(1),
            vote_b: mk(2),
        }
    };
    let before = sm.state_root();
    assert!(matches!(
        sm.apply_evidence(std::slice::from_ref(&ev), 2),
        Err(CoreError::InvalidEvidence(_))
    ));
    assert!(
        sm.apply_evidence(&[ev], 1).is_ok(),
        "version 1 still slashes"
    );

    let mut sm2 = bonded_state(&[(0, 100)]).0;
    let root = sm2.state_root();
    sm2.account_downtime(&ValidatorBitmap::empty(4), 2).unwrap();
    assert_eq!(sm2.state_root(), root, "counters untouched under staking");
    assert_ne!(before, sm.state_root(), "and version 1 changed state");
}
