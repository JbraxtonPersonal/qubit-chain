use super::*;
use qubit_core::dev_genesis;
use qubit_core::genesis::DEV_GENESIS_BALANCE;
use qubit_core::{dev_keypair, Address, Transaction};

fn collect_broadcasts(events: Vec<ConsensusEvent>) -> Vec<ConsensusMessage> {
    events
        .into_iter()
        .filter_map(|e| match e {
            ConsensusEvent::Broadcast(m) => Some(m),
            _ => None,
        })
        .collect()
}

fn dispatch_events(engines: &mut [ConsensusEngine], events: Vec<ConsensusEvent>) {
    for event in events {
        match event {
            ConsensusEvent::Broadcast(msg) => {
                for e in engines.iter_mut() {
                    e.handle_message(msg.clone());
                }
            }
            ConsensusEvent::Finalized { block, .. } => {
                for e in engines.iter_mut() {
                    e.apply_external_finalized_block(block.clone());
                }
            }
            ConsensusEvent::EnterRound { .. } => {}
        }
    }
}

fn collect_all_events(events: Vec<ConsensusEvent>) -> (Vec<ConsensusMessage>, Vec<ConsensusEvent>) {
    let mut broadcasts = Vec::new();
    let mut rest = Vec::new();
    for e in events {
        match e {
            ConsensusEvent::Broadcast(m) => broadcasts.push(m),
            other => rest.push(other),
        }
    }
    (broadcasts, rest)
}

fn run_consensus_until<F>(engines: &mut [ConsensusEngine], mut done: F)
where
    F: FnMut(&[ConsensusEngine]) -> bool,
{
    consensus_until(engines, true, 200, &mut done);
}

fn continue_consensus_until<F>(engines: &mut [ConsensusEngine], mut done: F)
where
    F: FnMut(&[ConsensusEngine]) -> bool,
{
    consensus_until(engines, false, 1000, &mut done);
}

fn consensus_until<F>(
    engines: &mut [ConsensusEngine],
    start_height: bool,
    max_steps: usize,
    done: &mut F,
) where
    F: FnMut(&[ConsensusEngine]) -> bool,
{
    let mut pending = Vec::new();
    if start_height {
        let mut side_effects = Vec::new();
        for e in engines.iter_mut() {
            let events = e.start_height(1);
            let (broadcasts, rest) = collect_all_events(events);
            pending.extend(broadcasts);
            side_effects.extend(rest);
        }
        dispatch_events(engines, side_effects);
    }

    for step in 0..max_steps {
        if done(engines) {
            return;
        }
        if pending.is_empty() {
            let mut side_effects = Vec::new();
            for e in engines.iter_mut() {
                for _ in 0..super::PROPOSE_GRACE_TICKS {
                    let events = e.periodic_tick();
                    let (broadcasts, rest) = collect_all_events(events);
                    pending.extend(broadcasts);
                    side_effects.extend(rest);
                }
            }
            dispatch_events(engines, side_effects);
        }
        let mut next = Vec::new();
        let mut side_effects = Vec::new();
        for msg in std::mem::take(&mut pending) {
            for e in engines.iter_mut() {
                let events = e.handle_message(msg.clone());
                let (broadcasts, rest) = collect_all_events(events);
                next.extend(broadcasts);
                side_effects.extend(rest);
            }
        }
        dispatch_events(engines, side_effects);
        pending = next;
        if pending.is_empty() && step % 5 == 4 {
            let mut side_effects = Vec::new();
            for e in engines.iter_mut() {
                for _ in 0..super::PROPOSE_GRACE_TICKS {
                    let events = e.periodic_tick();
                    let (broadcasts, rest) = collect_all_events(events);
                    pending.extend(broadcasts);
                    side_effects.extend(rest);
                }
            }
            dispatch_events(engines, side_effects);
        }
    }
}

#[test]
fn four_validators_finalize_block() {
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    run_consensus_until(&mut engines, |engines| {
        engines.iter().filter(|e| e.finalized_height() >= 1).count() >= QUORUM
    });

    assert!(
        engines.iter().filter(|e| e.finalized_height() >= 1).count() >= QUORUM,
        "expected quorum of validators to finalize at least one block"
    );
}

#[test]
fn proposer_is_round_robin() {
    assert_eq!(ValidatorSet::proposer(5, 0), 1);
    assert_eq!(ValidatorSet::proposer(5, 1), 2);
}

#[test]
fn min_active_floor_calculation_cases() {
    let floor = min_active_validator_floor(4);
    assert_eq!(floor, 3, "4-validator floor should be ceil(8/3)=3");

    // One below floor.
    assert!(2 < floor);
    // Exactly at floor.
    assert_eq!(3, floor);
    // One above floor.
    assert!(4 > floor);
}

#[test]
fn validator_catches_up_to_higher_round() {
    let (state, genesis) = dev_genesis();
    let mut lagging = ConsensusEngine::with_dev_genesis(0, state.clone(), &genesis);
    let mut ahead = ConsensusEngine::with_dev_genesis(1, state, &genesis);

    lagging.start_height(1);
    ahead.start_height(1);
    ahead.enter_round(3);

    assert_eq!(lagging.round(), 0);
    assert_eq!(ahead.round(), 3);

    let vote = ahead
        .cast_prevote()
        .into_iter()
        .find_map(|e| match e {
            ConsensusEvent::Broadcast(ConsensusMessage::Vote(v)) => Some(v),
            _ => None,
        })
        .expect("ahead should broadcast prevote");

    lagging.handle_message(ConsensusMessage::Vote(vote));
    assert_eq!(lagging.round(), 3, "lagging validator should jump to peer round");
}

#[test]
fn three_validators_continue_when_one_absent() {
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..3)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    run_consensus_until(&mut engines, |engines| {
        engines.iter().filter(|e| e.finalized_height() >= 2).count() >= QUORUM
    });

    assert!(
        engines.iter().filter(|e| e.finalized_height() >= 2).count() >= QUORUM,
        "3 live validators should keep finalizing when the 4th is absent"
    );
}

/// In-process regression for absent-validator transfer; full coverage is in
/// `qubit-node` integration test `validator_failure`.
#[test]
#[ignore = "covered by validator_failure e2e; in-process harness desyncs on mark absent"]
fn four_validators_finalize_after_one_marked_absent() {
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..3)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    for e in engines.iter_mut() {
        e.mark_validator_absent(3);
    }

    run_consensus_until(&mut engines, |engines| {
        engines.iter().all(|e| e.finalized_height() >= 3)
    });

    let sender = dev_keypair(0);
    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    let tx_body = Transaction {
        sender: sender.public.0,
        recipient,
        value: 50,
        nonce: 0,
    };
    let sig = sender.sign(&tx_body.signing_bytes());
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };

    for e in engines.iter_mut() {
        e.submit_transaction(signed.clone()).unwrap();
    }

    continue_consensus_until(&mut engines, |engines| {
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        engines.iter().filter(|e| {
            e.state()
                .account(&recipient)
                .map(|a| a.balance == DEV_GENESIS_BALANCE + 50)
                .unwrap_or(false)
        }).count() >= 3
    });

    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    let finalized = engines
        .iter()
        .filter(|e| {
            e.state()
                .account(&recipient)
                .map(|a| a.balance == DEV_GENESIS_BALANCE + 50)
                .unwrap_or(false)
        })
        .count();
    assert!(
        finalized >= 3,
        "expected 3 live validators to finalize transfer after v3 absent, got {finalized}"
    );
}

#[test]
fn partial_block_prevotes_do_not_deadlock_timeout() {
    let (state, genesis) = dev_genesis();
    let mut proposer = ConsensusEngine::with_dev_genesis(1, state.clone(), &genesis);
    let mut voter0 = ConsensusEngine::with_dev_genesis(0, state.clone(), &genesis);
    let mut voter2 = ConsensusEngine::with_dev_genesis(2, state, &genesis);

    for e in [&mut voter0, &mut voter2] {
        e.mark_validator_absent(3);
        e.start_height(5);
    }
    proposer.mark_validator_absent(3);
    let pending = collect_broadcasts(proposer.start_height(5));
    let proposal_msg = pending
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("proposer broadcasts proposal");

    proposer.handle_message(proposal_msg.clone());
    voter0.handle_message(proposal_msg.clone());
    // voter2 never sees the proposal

    for _ in 0..super::PROPOSE_GRACE_TICKS {
        let _ = voter0.periodic_tick();
        let _ = voter2.periodic_tick();
        let _ = proposer.periodic_tick();
    }

    let events = voter2.periodic_tick();
    assert!(
        !events.is_empty() || voter2.prevotes.get(&2).map(|v| v.block_hash) == Some([0u8; 32]),
        "voter without proposal should nil-vote after timeout, not deadlock"
    );
}

#[test]
fn four_validators_finalize_transfer() {
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    let sender = dev_keypair(0);
    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    let tx_body = Transaction {
        sender: sender.public.0,
        recipient,
        value: 100,
        nonce: 0,
    };
    let sig = sender.sign(&tx_body.signing_bytes());
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };

    for e in engines.iter_mut() {
        e.submit_transaction(signed.clone()).unwrap();
    }

    run_consensus_until(&mut engines, |engines| {
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        engines.iter().any(|e| {
            e.state()
                .account(&recipient)
                .map(|a| a.balance > DEV_GENESIS_BALANCE)
                .unwrap_or(false)
        })
    });

    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    let finalized = engines
        .iter()
        .filter(|e| {
            e.state()
                .account(&recipient)
                .map(|a| a.balance == DEV_GENESIS_BALANCE + 100)
                .unwrap_or(false)
        })
        .count();
    assert!(
        finalized >= QUORUM,
        "expected quorum validators to apply transfer, got {finalized}"
    );
}

#[test]
fn mempool_tx_included_in_block() {
    let (state, genesis) = dev_genesis();
    let mut engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);

    let sender = dev_keypair(0);
    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    let tx_body = Transaction {
        sender: sender.public.0,
        recipient,
        value: 100,
        nonce: 0,
    };
    let sig = sender.sign(&tx_body.signing_bytes());
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };
    engine.submit_transaction(signed).unwrap();

    let block = engine.build_proposal_block().unwrap();
    assert_eq!(block.transactions.len(), 1);
    assert_eq!(block.header.prev_hash, genesis.hash());
}

#[test]
fn forged_vote_is_rejected_and_does_not_count() {
    let (state, genesis) = dev_genesis();
    // Validator 2 is not proposer at height 1 round 0.
    let mut engine = ConsensusEngine::with_dev_genesis(2, state, &genesis);
    engine.start_height(1);

    let vote = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 0,
        block_hash: [9u8; 32],
        validator: 0,
    };
    let forged = SignedVote {
        vote,
        signature: [0u8; qubit_crypto::DSA_SIG_LEN],
    };
    assert!(!signing::verify_vote(
        &ValidatorSetKeys::dev_derived(),
        &forged.vote,
        &forged.signature
    ));

    engine.handle_message(ConsensusMessage::Vote(forged));
    assert_eq!(engine.prevote_count(), 0);
}

#[test]
fn equivocation_queues_evidence_and_slashes_only_in_block() {
    use qubit_core::DEV_TESTNET_BOND_AMOUNT;

    let (state, genesis) = dev_genesis();
    let mut engine = ConsensusEngine::with_dev_genesis(1, state, &genesis);
    engine.start_height(1);

    let equiv = 2u8;
    let other = 0u8;
    let h_a = [1u8; 32];
    let h_b = [2u8; 32];

    let vote_a = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 0,
        block_hash: h_a,
        validator: equiv,
    };
    let sig_a = signing::sign_vote(&vote_a, &keys::validator_keypair(equiv));
    engine.handle_message(ConsensusMessage::Vote(SignedVote {
        vote: vote_a,
        signature: sig_a,
    }));

    let vote_b = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 0,
        block_hash: h_b,
        validator: equiv,
    };
    let sig_b = signing::sign_vote(&vote_b, &keys::validator_keypair(equiv));
    engine.handle_message(ConsensusMessage::Vote(SignedVote {
        vote: vote_b,
        signature: sig_b,
    }));

    assert_eq!(
        engine.state().validator_bonded_stake(equiv).unwrap(),
        DEV_TESTNET_BOND_AMOUNT,
        "local observation must not slash bonds"
    );

    let mut block = engine.build_proposal_block().expect("proposal with evidence");
    assert_eq!(block.evidence.len(), 1);
    // Attach a valid commit certificate (all four validators precommit for
    // this proposal). `equiv` is still active at cert-verification time.
    let proposal_hash = block.proposal_hash();
    let mut mask = 0u8;
    let mut cert = Vec::new();
    for vid in 0u8..VALIDATOR_COUNT as u8 {
        let precommit = Vote {
            vote_type: VoteType::Precommit,
            height: block.header.height,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        };
        let sig = signing::sign_vote(&precommit, &keys::validator_keypair(vid));
        cert.push(SignedVote {
            vote: precommit,
            signature: sig,
        });
        mask |= 1 << vid;
    }
    block.commit_participants = mask;
    block.commit_precommits = cert;
    engine.state_mut().apply_block(&block).unwrap();

    assert_eq!(engine.state().validator_bonded_stake(equiv).unwrap(), 0);
    assert_eq!(
        engine.state().validator_bonded_stake(other).unwrap(),
        DEV_TESTNET_BOND_AMOUNT
    );
}

/// Build an honest height-1 finalized block with a full valid certificate.
fn honest_finalized_block(state: &StateMachine, genesis: &Block) -> Block {
    let mut block = Block {
        header: qubit_core::block::BlockHeader {
            height: 1,
            prev_hash: genesis.hash(),
            state_root: [0u8; 32],
            proposer: ValidatorSet::proposer(1, 0),
            timestamp: 1,
        },
        transactions: Vec::new(),
        evidence: Vec::new(),
        commit_participants: 0,
        commit_precommits: Vec::new(),
    };
    block.header.state_root = state.preview_state_root_after_proposal(&block).unwrap();
    let proposal_hash = block.proposal_hash();
    let mut mask = 0u8;
    let mut cert = Vec::new();
    for vid in 0u8..VALIDATOR_COUNT as u8 {
        let precommit = Vote {
            vote_type: VoteType::Precommit,
            height: 1,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        };
        let sig = signing::sign_vote(&precommit, &keys::validator_keypair(vid));
        cert.push(SignedVote {
            vote: precommit,
            signature: sig,
        });
        mask |= 1 << vid;
    }
    block.commit_participants = mask;
    block.commit_precommits = cert;
    block
}

#[test]
fn follower_accepts_honest_finalized_block() {
    let (state, genesis) = dev_genesis();
    let block = honest_finalized_block(&state, &genesis);

    let mut follower = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    follower.start_height(1);
    follower.apply_external_finalized_block(block);
    assert_eq!(follower.finalized_height(), 1);
}

#[test]
fn follower_rejects_byzantine_forged_commit_participants() {
    let (state, genesis) = dev_genesis();
    let honest = honest_finalized_block(&state, &genesis);

    // Byzantine proposer clears validator 0's participation bit (framing it
    // for downtime) while the certificate still proves 0 precommitted.
    let mut forged = honest.clone();
    forged.commit_participants &= !(1 << 0);

    let mut follower = ConsensusEngine::with_dev_genesis(3, state.clone(), &genesis);
    follower.start_height(1);
    let events = follower.apply_external_finalized_block(forged);
    assert!(events.is_empty(), "forged block must be rejected");
    assert_eq!(
        follower.finalized_height(),
        0,
        "follower must not advance on a forged commit_participants claim"
    );

    // Byzantine proposer marks a validator present without a precommit.
    let mut inflated = honest.clone();
    inflated.commit_precommits.retain(|v| v.vote.validator != 0);
    // bit 0 stays set in commit_participants -> certificate no longer backs it
    let mut follower2 = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    follower2.start_height(1);
    let events = follower2.apply_external_finalized_block(inflated);
    assert!(events.is_empty(), "unbacked participation claim must be rejected");
    assert_eq!(follower2.finalized_height(), 0);
}

#[test]
fn wrong_validator_signature_does_not_count_toward_quorum() {
    let (state, genesis) = dev_genesis();
    let mut proposer = ConsensusEngine::with_dev_genesis(1, state.clone(), &genesis);
    let mut observer = ConsensusEngine::with_dev_genesis(2, state, &genesis);
    observer.start_height(1);

    let pending = collect_broadcasts(proposer.start_height(1));
    let proposal_msg = pending
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("signed proposal");

    observer.handle_message(proposal_msg);
    assert_eq!(observer.prevote_count(), 1, "observer self-prevote only");

    let proposal_hash = observer.proposal.as_ref().unwrap().proposal_hash();

    for vid in [1u8] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        };
        let sig = signing::sign_vote(&vote, &keys::validator_keypair(vid));
        observer.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }

    let forged_vote = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 0,
        block_hash: proposal_hash,
        validator: 3,
    };
    let bad_sig = signing::sign_vote(&forged_vote, &keys::validator_keypair(0));
    observer.handle_message(ConsensusMessage::Vote(SignedVote {
        vote: forged_vote,
        signature: bad_sig,
    }));

    assert_eq!(
        observer.prevote_count(),
        2,
        "forged vote must not be counted toward quorum"
    );
    assert!(
        observer.step() != ConsensusStep::Precommit,
        "quorum must not be reached with a forged vote substituting for validator 3"
    );
}

// ---- sync catch-up path verifies blocks (not a trust path) ----

#[test]
fn catch_up_accepts_honest_block_and_advances() {
    let (state, genesis) = dev_genesis();
    let block = honest_finalized_block(&state, &genesis);

    let mut node = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    let events = node.catch_up_block(block);

    assert_eq!(node.finalized_height(), 1, "honest catch-up block must apply");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ConsensusEvent::Finalized { .. })),
        "catch-up must emit a Finalized event carrying the snapshot to persist"
    );
}

#[test]
fn catch_up_rejects_tampered_state_root() {
    let (state, genesis) = dev_genesis();
    let mut block = honest_finalized_block(&state, &genesis);
    // A plausible-looking block whose state transition does not match its
    // claimed root — exactly what a buggy/malicious sync peer might serve.
    block.header.state_root[0] ^= 0xFF;

    let mut node = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    let events = node.catch_up_block(block);

    assert!(events.is_empty(), "tampered block must be rejected by sync");
    assert_eq!(
        node.finalized_height(),
        0,
        "sync must never adopt state from a block that fails verification"
    );
}

#[test]
fn catch_up_rejects_forged_commit_certificate() {
    let (state, genesis) = dev_genesis();
    let mut block = honest_finalized_block(&state, &genesis);
    // Corrupt a precommit signature: the supermajority proof no longer holds.
    block.commit_precommits[0].signature[0] ^= 0xFF;

    let mut node = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    let events = node.catch_up_block(block);

    assert!(
        events.is_empty(),
        "block with a forged commit certificate must be rejected by sync"
    );
    assert_eq!(node.finalized_height(), 0);
}

#[test]
fn catch_up_rejects_block_that_does_not_link() {
    let (state, genesis) = dev_genesis();
    let mut block = honest_finalized_block(&state, &genesis);
    // Break chain linkage: prev_hash no longer matches our finalized head.
    block.header.prev_hash[0] ^= 0xFF;

    let mut node = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    let events = node.catch_up_block(block);

    assert!(events.is_empty(), "non-linking block must be rejected");
    assert_eq!(node.finalized_height(), 0);
}

#[test]
fn late_proposal_after_nil_precommit_is_ignored_and_round_advances() {
    let (state, genesis) = dev_genesis();
    let mut proposer = ConsensusEngine::with_dev_genesis(1, state.clone(), &genesis);
    let mut victim = ConsensusEngine::with_dev_genesis(3, state, &genesis);

    proposer.start_height(1);
    victim.start_height(1);

    // Victim never sees the proposal and times out to nil prevote.
    for _ in 0..(super::PROPOSE_GRACE_TICKS + 1) {
        let _ = victim.periodic_tick();
    }
    assert_eq!(
        victim.prevotes.get(&3).map(|v| v.block_hash),
        Some([0u8; 32]),
        "victim should have nil-prevoted before proposal arrival"
    );

    // Feed matching nil prevotes from two peers to reach quorum=3 and force
    // victim into nil precommit at the same height/round.
    for peer in [0u8, 2u8] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: [0u8; 32],
            validator: peer,
        };
        let sig = signing::sign_vote(&vote, &keys::validator_keypair(peer));
        let _ = victim.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }

    let nil = [0u8; 32];
    assert_eq!(
        victim.precommits.get(&3).map(|v| v.block_hash),
        Some(nil),
        "victim should have nil-precommitted before receiving a proposal"
    );

    // Now deliver the proposer's height/round-matching proposal late.
    let proposal_msg = collect_broadcasts(proposer.start_height(1))
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("proposer emits proposal");
    let _ = victim.handle_message(proposal_msg);

    // Regression target: no second conflicting precommit is cast for this
    // height/round when a late proposal arrives.
    assert!(
        victim.pending_evidence.is_empty(),
        "late proposal after precommit must not create equivocation evidence"
    );
    assert_eq!(
        victim.precommits.get(&3).map(|v| v.block_hash),
        Some(nil),
        "victim keeps its original round-0 nil precommit"
    );

    // Liveness check: normal timeout/round-advance still moves forward.
    for peer in [0u8, 2u8] {
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height: 1,
            round: 0,
            block_hash: nil,
            validator: peer,
        };
        let sig = signing::sign_vote(&vote, &keys::validator_keypair(peer));
        let _ = victim.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }
    assert_eq!(
        victim.round(),
        1,
        "victim should advance to next round after nil-precommit quorum"
    );
}

#[test]
fn nil_precommitted_validator_follows_network_round_jump() {
    let (state, genesis) = dev_genesis();
    let mut victim = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    victim.start_height(1);

    // Victim times out and nil-prevotes.
    for _ in 0..(super::PROPOSE_GRACE_TICKS + 1) {
        let _ = victim.periodic_tick();
    }
    let nil = [0u8; 32];
    assert_eq!(
        victim.prevotes.get(&3).map(|v| v.block_hash),
        Some(nil),
        "victim should have nil-prevoted"
    );

    // Feed quorum nil prevotes so victim nil-precommits round 0.
    for peer in [0u8, 2u8] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: nil,
            validator: peer,
        };
        let sig = signing::sign_vote(&vote, &keys::validator_keypair(peer));
        let _ = victim.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }
    assert_eq!(
        victim.precommits.get(&3).map(|v| v.block_hash),
        Some(nil),
        "victim should have nil-precommitted round 0"
    );

    // Network has already moved on: a higher-round vote arrives.
    let ahead_vote = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 2,
        block_hash: nil,
        validator: 1,
    };
    let ahead_sig = signing::sign_vote(&ahead_vote, &keys::validator_keypair(1));
    let _ = victim.handle_message(ConsensusMessage::Vote(SignedVote {
        vote: ahead_vote,
        signature: ahead_sig,
    }));

    // Must follow network round advancement (not stall waiting on local round-0 quorum).
    assert_eq!(victim.round(), 2, "victim should jump to network round");
}

#[test]
fn cold_start_delayed_round0_proposal_does_not_equivocate_precommit_or_prevote() {
    let (state, genesis) = dev_genesis();
    // Height-1 cold start; proposer for (1,0) is validator 1.
    let mut proposer = ConsensusEngine::with_dev_genesis(1, state.clone(), &genesis);
    let mut victim = ConsensusEngine::with_dev_genesis(0, state, &genesis);

    proposer.start_height(1);
    victim.start_height(1);

    // Victim does not receive round-0 proposal in time and nil-prevotes.
    for _ in 0..(super::PROPOSE_GRACE_TICKS + 1) {
        let _ = victim.periodic_tick();
    }
    let nil = [0u8; 32];
    assert_eq!(victim.prevotes.get(&0).map(|v| v.block_hash), Some(nil));

    // Delayed proposal arrives for the SAME height/round.
    let proposal_msg = collect_broadcasts(proposer.start_height(1))
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("proposer emits proposal");
    let _ = victim.handle_message(proposal_msg);

    // Regression target: no conflicting second vote for same height/round.
    assert!(
        victim.pending_evidence.is_empty(),
        "delayed round-0 proposal after local nil vote must not queue equivocation evidence"
    );
    assert_eq!(
        victim.prevotes.get(&0).map(|v| v.block_hash),
        Some(nil),
        "victim must retain original round-0 nil prevote"
    );
}

#[test]
fn unsigned_proposal_is_rejected() {
    let (state, genesis) = dev_genesis();
    // Validator 2 is not proposer at height 1 round 0.
    let mut engine = ConsensusEngine::with_dev_genesis(2, state, &genesis);
    engine.start_height(1);

    let mut block = genesis;
    block.header.height = 1;
    block.header.proposer = 0;
    let unsigned = SignedProposal {
        height: 1,
        round: 0,
        proposer: 0,
        block,
        signature: [0u8; qubit_crypto::DSA_SIG_LEN],
    };
    assert!(!unsigned.verify(&ValidatorSetKeys::dev_derived()));
    engine.handle_message(ConsensusMessage::Proposal(unsigned));
    assert!(engine.proposal.is_none());
}
