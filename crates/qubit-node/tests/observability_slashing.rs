//! Cross-check: the observability layer's slash events must match what the
//! state engine actually did, not merely look plausible.
//!
//! Two scenarios drive the real engine's slashing and feed the same evidence
//! through [`events_in_block`]:
//!
//! - **Before staking**: a finalized block carrying evidence zeroes the fixed
//!   validator's bond. The event must name that validator's key, at that
//!   height, with a full slash.
//! - **Under staking**: evidence slashes a share of everything the key has
//!   locked, bonded and unbonding, and bans it. The event must report the
//!   engine's own slash share, the stake that remains, and agree with the
//!   registry that the key is banned. It must also name validators outside the
//!   original set, which no seat-numbered watcher could.
//!
//! Downtime is not covered: under staking it is counted and costs nothing.

use qubit_core::block::{Block, BlockHeader};
use qubit_core::consensus_signing::vote_signing_bytes;
use qubit_core::consensus_vote::{SignedVote, Vote, VoteType};
use qubit_core::evidence::EquivocationEvidence;
use qubit_core::validator_keys::validator_keypair;
use qubit_core::vesting::{LockedValidator, StakeVest};
use qubit_core::{
    dev_genesis, FeeParams, StakingParams, ValidatorId, DEV_TESTNET_BOND_AMOUNT,
    DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS,
};
use qubit_node::observe::slashing::{events_in_block, short_key};

fn signed_vote(vote: Vote) -> SignedVote {
    let sig = validator_keypair(vote.validator)
        .sign(&vote_signing_bytes(&qubit_core::dev_chain_id(), &vote))
        .0;
    SignedVote {
        vote,
        signature: sig,
    }
}

fn commit_cert(
    block: &Block,
    present: &[ValidatorId],
) -> (qubit_core::ValidatorBitmap, Vec<SignedVote>) {
    let proposal_hash = block.proposal_hash();
    let mut mask = qubit_core::ValidatorBitmap::empty(4);
    let mut cert = Vec::new();
    for &vid in present {
        cert.push(signed_vote(Vote {
            vote_type: VoteType::Precommit,
            height: block.header.height,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        }));
        mask.set(vid as usize);
    }
    (mask, cert)
}

#[test]
fn equivocation_before_staking_matches_engine_ground_truth() {
    let (mut sm, genesis) = dev_genesis();
    sm.apply_block(&genesis).unwrap();

    let vote_a = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 0,
        block_hash: [1u8; 32],
        validator: 2,
    };
    let vote_b = Vote {
        block_hash: [2u8; 32],
        ..vote_a.clone()
    };
    let evidence = EquivocationEvidence {
        signer: validator_keypair(2).public.0,
        vote_a: signed_vote(vote_a),
        vote_b: signed_vote(vote_b),
    };

    let mut block = Block {
        header: BlockHeader {
            protocol_version: 1,
            height: 1,
            prev_hash: genesis.hash(),
            state_root: [0u8; 32],
            proposer: 1,
            timestamp: 1,
        },
        transactions: Vec::new(),
        evidence: vec![evidence.clone()],
        last_commit_precommits: Vec::new(),
        commit_participants: Default::default(),
        commit_precommits: Vec::new(),
    };
    block.header.state_root = sm.preview_state_root_after_proposal(&block).unwrap();
    // Certificate from 0,1,3 (equivocator 2 left out so the cert is clean).
    let (mask, cert) = commit_cert(&block, &[0, 1, 3]);
    block.commit_participants = mask;
    block.commit_precommits = cert;

    assert_eq!(
        sm.validator_bonded_stake(2).unwrap(),
        DEV_TESTNET_BOND_AMOUNT
    );
    sm.apply_block(&block).unwrap();
    assert_eq!(
        sm.validator_bonded_stake(2).unwrap(),
        0,
        "engine slashed it"
    );

    let signers: Vec<_> = block.evidence.iter().map(|e| e.signer).collect();
    let events = events_in_block(1, &signers, None, 0);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].validator,
        short_key(&validator_keypair(2).public.0)
    );
    assert_eq!(events[0].height, 1);
    assert_eq!(
        events[0].slash_bps, DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS,
        "the engine took the whole bond"
    );
    assert!(events[0].consistent);
}

#[test]
fn equivocation_under_staking_matches_engine_ground_truth() {
    // A validator that is not among the four fixed ones: key number 9.
    let keys: Vec<_> = [9u8, 10].iter().map(|n| validator_keypair(*n)).collect();
    let stake = 1_000_000u128;
    let vest = StakeVest {
        total: stake,
        start_height: 1,
        duration_blocks: 1_000,
    };
    let locked: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, kp)| LockedValidator {
            key: kp.public.0,
            kem_key: [i as u8; qubit_crypto::KEM_PUBKEY_LEN],
            amount: stake,
            vest,
        })
        .collect();
    let (sm, _) = dev_genesis();
    let mut sm = sm
        .with_staking_params(StakingParams {
            fee: FeeParams::FREE,
            ..StakingParams::MAINLINE
        })
        .with_protocol_schedule(
            qubit_core::protocol::ProtocolSchedule::new(vec![(
                0,
                qubit_core::protocol::STAKING_VERSION,
            )])
            .unwrap(),
        )
        .with_locked_validators(&locked)
        .unwrap();

    // Evidence is only accepted for a height whose validator set is on record,
    // so seat the launch set first, as a real chain does in its genesis block.
    let genesis = qubit_core::genesis::genesis_block(&sm);
    sm.apply_block(&genesis).unwrap();

    let victim = &keys[0];
    let mk = |hash: u8| {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 3,
            round: 0,
            block_hash: [hash; 32],
            validator: 0,
        };
        let signature = victim.sign(&vote_signing_bytes(sm.chain_id(), &vote)).0;
        SignedVote { vote, signature }
    };
    let evidence = EquivocationEvidence {
        signer: victim.public.0,
        vote_a: mk(1),
        vote_b: mk(2),
    };

    let before = sm
        .registry()
        .get(&victim.public.0)
        .unwrap()
        .locked()
        .unwrap();
    sm.apply_evidence_at(&evidence, 5).unwrap();
    let after = sm.registry().get(&victim.public.0).unwrap();
    let bps = sm.staking_params().equivocation_slash_bps;
    assert_eq!(
        after.locked().unwrap(),
        before - before * bps as u128 / 10_000
    );

    let events = events_in_block(5, &[evidence.signer], Some(sm.registry()), bps);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].validator, short_key(&victim.public.0));
    assert_eq!(events[0].slash_bps, bps);
    assert_eq!(events[0].remaining, after.locked().unwrap());
    assert!(events[0].consistent, "the registry shows the key banned");

    // The other validator was not touched, and no event names it.
    let other = sm.registry().get(&keys[1].public.0).unwrap();
    assert!(!other.banned);
    assert_eq!(other.bonded, stake);
}
