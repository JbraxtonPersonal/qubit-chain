//! Certificates and commits are read against the validators of their own
//! height: the epoch's active set under staking, never today's set.

use super::*;
use crate::block::{Block, BlockHeader};
use crate::consensus_signing::vote_signing_bytes;
use crate::consensus_vote::{SignedVote, Vote};
use crate::fees::FeeParams;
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
        fee: FeeParams::FREE,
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

/// A block at the end of an epoch, certified, whose header commits to `sm`.
fn checkpointed(sm: &StateMachine, signers: &[&DsaKeypair]) -> (crate::Checkpoint, Block) {
    let mut block = block_at(EPOCH + 3);
    block.header.state_root = sm.state_root();
    certify(sm, &mut block, signers);
    let checkpoint = crate::Checkpoint {
        height: block.header.height,
        block_hash: block.hash(),
    };
    (checkpoint, block)
}

fn restore(
    sm: &StateMachine,
    checkpoint: crate::Checkpoint,
    block: &Block,
    snapshot: crate::StateSnapshot,
) -> Result<StateMachine, CoreError> {
    let set = sm.validator_set.clone();
    StateMachine::from_checkpoint(set, sm.chain_id(), checkpoint, block, snapshot)
}

#[test]
fn a_state_copy_that_matches_its_checkpoint_is_accepted() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let (checkpoint, block) = checkpointed(&sm, &[&kps[0], &kps[1], &kps[2]]);
    let restored = restore(&sm, checkpoint, &block, sm.export_snapshot()).unwrap();
    assert_eq!(restored.state_root(), sm.state_root());
}

#[test]
fn an_altered_state_copy_is_refused() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let (checkpoint, block) = checkpointed(&sm, &[&kps[0], &kps[1], &kps[2]]);

    let mut richer = sm.export_snapshot();
    richer.accounts[0].1.balance += 1;
    assert!(restore(&sm, checkpoint, &block, richer).is_err());

    // Handing one validator all the power must not go unnoticed either.
    let mut captured = sm.export_snapshot();
    captured.active_sets[0].members[0].power = 1_000_000;
    assert!(restore(&sm, checkpoint, &block, captured).is_err());

    let mut elsewhere = sm.export_snapshot();
    elsewhere.chain_id = [9u8; 32];
    assert!(restore(&sm, checkpoint, &block, elsewhere).is_err());
}

#[test]
fn a_block_the_checkpoint_does_not_name_is_refused() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let (checkpoint, _) = checkpointed(&sm, &[&kps[0], &kps[1], &kps[2]]);

    // Consistent with itself in every way, and properly signed.
    let mut other = sm.clone();
    other.accounts.values_mut().next().unwrap().balance += 1;
    let (_, forged) = checkpointed(&other, &[&kps[0], &kps[1], &kps[2]]);
    assert!(restore(&sm, checkpoint, &forged, other.export_snapshot()).is_err());
}

#[test]
fn a_checkpoint_block_without_a_quorum_is_refused() {
    let (mut sm, kps) = bonded_state(&[(0, 100), (1, 100), (2, 100), (3, 100)]);
    sm.settle_staking(EPOCH, 2).unwrap();
    let (checkpoint, block) = checkpointed(&sm, &[&kps[0], &kps[1]]);
    assert!(restore(&sm, checkpoint, &block, sm.export_snapshot()).is_err());
}

#[test]
fn live_upgrade_is_atomic_and_replays_across_the_epoch() {
    use crate::codec::Decode;
    let (sm, _) = dev_genesis();
    let mut sm = sm
        .with_chain_id([0xad; 32])
        .with_protocol_schedule(ProtocolSchedule::new(vec![(0, 2)]).unwrap())
        .with_staking_params(staking_params());
    let mut parent = crate::genesis::genesis_block(&sm);
    sm.apply_block(&parent).unwrap();
    let keys = keypairs();
    let signers: Vec<_> = keys[..4].iter().collect();
    for height in 1..=22 {
        let mut block = block_at(height);
        block.header.prev_hash = parent.hash();
        block.last_commit_precommits = parent.commit_precommits.clone();
        let version = if height < 21 { 2 } else { 3 };
        assert_eq!(sm.protocol_version_at(height), version);
        if height == 21 {
            assert!(matches!(
                sm.preview_state_root_after_proposal(&block),
                Err(CoreError::WrongProtocolVersion { .. })
            ));
            assert!(sm.validate_upgrade_history(21).is_err());
        }
        block.header.protocol_version = version;
        let before = sm.export_snapshot();
        block.header.state_root = sm.preview_state_root_after_proposal(&block).unwrap();
        assert_eq!(sm.export_snapshot(), before);
        if height == 21 {
            let mut bad = block.clone();
            bad.header.state_root[0] ^= 1;
            certify(&sm, &mut bad, &signers);
            assert!(matches!(
                sm.apply_block(&bad),
                Err(CoreError::InvalidStateRoot { .. })
            ));
            assert_eq!(sm.export_snapshot(), before);
        }
        certify(&sm, &mut block, &signers);
        sm.apply_block(&block).unwrap();
        if height == 21 {
            let mut expected = before.clone();
            expected.protocol = ProtocolSchedule::new(vec![(0, 2), (21, 3)]).unwrap();
            assert_eq!(sm.export_snapshot(), expected);
            assert!(sm.validate_upgrade_history(20).is_err());
            assert!(sm.apply_block(&block).is_err());
        }
        if height >= 20 {
            let mut bytes = Vec::new();
            before.encode(&mut bytes);
            let (snapshot, used) = StateSnapshot::decode(&bytes).unwrap();
            assert_eq!(used, bytes.len());
            let mut restarted =
                StateMachine::from_snapshot(sm.validator_set.clone(), snapshot).unwrap();
            restarted.validate_upgrade_history(height - 1).unwrap();
            restarted.apply_block(&block).unwrap();
            assert_eq!(restarted.export_snapshot(), sm.export_snapshot());
            let checkpoint = crate::Checkpoint {
                height,
                block_hash: block.hash(),
            };
            let synced = restore(&sm, checkpoint, &block, sm.export_snapshot()).unwrap();
            assert_eq!(synced.state_root(), sm.state_root());
        }
        parent = block;
    }
}
