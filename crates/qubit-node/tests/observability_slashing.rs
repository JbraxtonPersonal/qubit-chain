//! Cross-check: the observability layer's INFERRED slash events must match the
//! GROUND-TRUTH slashing the consensus/state engine actually performed — not
//! merely look plausible.
//!
//! For each scenario we drive the real `StateMachine` slashing path (the same
//! `apply_block` consensus uses), read the true bond change directly from the
//! engine before/after each block, and independently feed the finalized block's
//! evidence + post-state bonds through [`SlashWatcher`]. We then assert the
//! inferred event agrees with the engine on: WHICH validator, at WHAT height,
//! for WHAT reason — and that BOTH independent inference signals (evidence
//! presence AND bond-drop magnitude: 100% equivocation vs 25% downtime) agree.
//!
//! Scenarios mirror the ground-truth constructions proven in
//! `qubit-core::state` tests (`equivocation_evidence_in_block_slashes_once`,
//! `downtime_slashes_after_consecutive_absent_blocks`) and the multi-process
//! `validator_slashing` / `validator_chaos` e2e suites.

use qubit_core::block::{Block, BlockHeader};
use qubit_core::consensus_signing::vote_signing_bytes;
use qubit_core::consensus_vote::{SignedVote, Vote, VoteType};
use qubit_core::evidence::EquivocationEvidence;
use qubit_core::validator_keys::validator_keypair;
use qubit_core::{
    dev_genesis, StateMachine, ValidatorId, DEV_DOWNTIME_WINDOW_BLOCKS, DEV_TESTNET_BOND_AMOUNT,
    VALIDATOR_COUNT,
};

use qubit_node::observe::slashing::{SlashReason, SlashWatcher};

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

fn empty_block_with_cert(sm: &StateMachine, prev: &Block, present: &[ValidatorId]) -> Block {
    let mut block = Block {
        header: BlockHeader {
            protocol_version: 1,
            height: prev.header.height + 1,
            prev_hash: prev.hash(),
            state_root: [0u8; 32],
            proposer: 1,
            timestamp: prev.header.height + 1,
        },
        transactions: Vec::new(),
        evidence: Vec::new(),
        // A block carries its parent's commit; that is what downtime counts.
        last_commit_precommits: if prev.header.height >= 1 {
            prev.commit_precommits.clone()
        } else {
            Vec::new()
        },
        commit_participants: Default::default(),
        commit_precommits: Vec::new(),
    };
    block.header.state_root = sm.preview_state_root_after_proposal(&block).unwrap();
    let (mask, cert) = commit_cert(&block, present);
    block.commit_participants = mask;
    block.commit_precommits = cert;
    block
}

fn bonds(sm: &StateMachine) -> [u128; VALIDATOR_COUNT] {
    let mut out = [0u128; VALIDATOR_COUNT];
    for (id, b) in out.iter_mut().enumerate() {
        *b = sm.validator_bonded_stake(id as ValidatorId).unwrap();
    }
    out
}

/// A finalized block's ground truth from the engine: its evidence-named
/// validators and post-application bonds, plus the pre-application bonds so a
/// test can compute the true drop independently of the watcher.
struct Finalized {
    height: u64,
    evidence_validators: Vec<u8>,
    prev_bonds: [u128; VALIDATOR_COUNT],
    post_bonds: [u128; VALIDATOR_COUNT],
}

#[test]
fn inferred_equivocation_matches_engine_ground_truth() {
    let (mut sm, genesis) = dev_genesis();
    sm.apply_block(&genesis).unwrap();

    // Ground-truth equivocation by validator 2 at height 1.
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
    // Certificate from 0,1,3 (equivocator 2 excluded so it stays active for cert).
    let (mask, cert) = commit_cert(&block, &[0, 1, 3]);
    block.commit_participants = mask;
    block.commit_precommits = cert;

    let prev_bonds = bonds(&sm);
    sm.apply_block(&block).unwrap();
    let post_bonds = bonds(&sm);

    // Engine ground truth: validator 2's bond went 100% to zero.
    assert_eq!(prev_bonds[2], DEV_TESTNET_BOND_AMOUNT);
    assert_eq!(post_bonds[2], 0, "engine must fully slash the equivocator");

    let fin = Finalized {
        height: 1,
        evidence_validators: block.evidence.iter().map(|e| e.validator()).collect(),
        prev_bonds,
        post_bonds,
    };
    assert_cross_check(&[fin], 2, SlashReason::Equivocation, 10_000);
}

#[test]
fn inferred_downtime_matches_engine_ground_truth() {
    let (mut sm, genesis) = dev_genesis();
    sm.apply_block(&genesis).unwrap();

    // Validator 0 absent from every block; 1,2,3 form the quorum. The slash
    // lands on the (window + 1)-th absent block.
    let mut prev = genesis;
    let mut timeline = Vec::new();
    // One extra block: counting starts with the commit of block 1.
    for _ in 0..=DEV_DOWNTIME_WINDOW_BLOCKS + 1 {
        let block = empty_block_with_cert(&sm, &prev, &[1, 2, 3]);
        let prev_bonds = bonds(&sm);
        sm.apply_block(&block).unwrap();
        let post_bonds = bonds(&sm);
        timeline.push(Finalized {
            height: block.header.height,
            evidence_validators: Vec::new(), // downtime carries no evidence
            prev_bonds,
            post_bonds,
        });
        prev = block;
    }

    // Engine ground truth: exactly one block reduced validator 0's bond by 25%.
    let slashing_blocks: Vec<&Finalized> = timeline
        .iter()
        .filter(|f| f.post_bonds[0] < f.prev_bonds[0])
        .collect();
    assert_eq!(
        slashing_blocks.len(),
        1,
        "exactly one block should downtime-slash validator 0"
    );
    let drop = slashing_blocks[0].prev_bonds[0] - slashing_blocks[0].post_bonds[0];
    let expected_25pct = slashing_blocks[0].prev_bonds[0] * 2_500 / 10_000;
    assert_eq!(drop, expected_25pct, "engine downtime slash must be 25%");

    assert_cross_check(&timeline, 0, SlashReason::Downtime, 2_500);
}

/// Run the inference over a ground-truth timeline and assert it agrees with the
/// engine: same slashed validator, same height, same reason, both signals
/// consistent, and the magnitude matches the expected slash percentage.
fn assert_cross_check(
    timeline: &[Finalized],
    expected_validator: u8,
    expected_reason: SlashReason,
    expected_bps: u64,
) {
    // Baseline = genesis bonds (before any block in the timeline was applied).
    let mut watcher = SlashWatcher::new(timeline[0].prev_bonds.to_vec());

    let mut inferred = Vec::new();
    for f in timeline {
        let mut events = watcher.observe(f.height, &f.evidence_validators, &f.post_bonds);
        inferred.append(&mut events);
    }

    // Ground truth from the engine: which (height, validator) actually dropped.
    let truth: Vec<(u64, u8, u64)> = timeline
        .iter()
        .flat_map(|f| {
            (0..VALIDATOR_COUNT).filter_map(move |v| {
                if f.post_bonds[v] < f.prev_bonds[v] {
                    let drop_bps =
                        ((f.prev_bonds[v] - f.post_bonds[v]) * 10_000 / f.prev_bonds[v]) as u64;
                    Some((f.height, v as u8, drop_bps))
                } else {
                    None
                }
            })
        })
        .collect();

    // Timing + identity: inference must find exactly the engine's slash events.
    assert_eq!(
        inferred.len(),
        truth.len(),
        "inferred slash count must equal engine ground-truth count"
    );
    for (ev, (height, validator, drop_bps)) in inferred.iter().zip(truth.iter()) {
        assert_eq!(ev.height, *height, "slash height must match engine");
        assert_eq!(
            ev.validator, *validator,
            "slashed validator must match engine"
        );
        assert_eq!(
            ev.drop_bps, *drop_bps,
            "inferred magnitude must match engine"
        );
        assert_eq!(ev.validator, expected_validator);
        // Reason agreement AND the magnitude second-signal both hold.
        assert_eq!(
            ev.reason, expected_reason,
            "inferred reason must match scenario"
        );
        assert_eq!(ev.evidence_reason, expected_reason);
        assert_eq!(ev.magnitude_reason, expected_reason);
        assert!(
            ev.consistent,
            "evidence and magnitude signals must agree for a real engine slash"
        );
        assert!(
            (ev.drop_bps as i64 - expected_bps as i64).abs() <= 25,
            "drop magnitude {} bps must match expected {} bps",
            ev.drop_bps,
            expected_bps
        );
    }
}
