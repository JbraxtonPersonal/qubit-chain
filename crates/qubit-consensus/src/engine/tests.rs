use super::rounds::MAX_ROUND_LOOKAHEAD;
use super::*;
use qubit_core::dev_genesis;
use qubit_core::genesis::DEV_GENESIS_BALANCE;
use qubit_core::{dev_keypair, Address, Transaction};

/// Votes needed on the four-equal-validator dev network these tests run on.
const QUORUM: usize = 3;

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
    dispatch_events_selective_proposals(engines, events, None);
}

/// Like [`dispatch_events`], but when `proposal_recipients` is set only those
/// validators receive proposal broadcasts — simulates sustained gossip loss.
fn dispatch_events_selective_proposals(
    engines: &mut [ConsensusEngine],
    events: Vec<ConsensusEvent>,
    proposal_recipients: Option<&[u8]>,
) {
    for event in events {
        match event {
            ConsensusEvent::Broadcast(ConsensusMessage::Proposal(msg)) => {
                let targets: Vec<u8> = match proposal_recipients {
                    Some(ids) => ids.to_vec(),
                    None => (0..engines.len() as u8).collect(),
                };
                for id in targets {
                    engines[id as usize].handle_message(ConsensusMessage::Proposal(msg.clone()));
                }
            }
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

fn tick_all_dispatch(engines: &mut [ConsensusEngine], steps: usize) {
    for _ in 0..steps {
        let mut all_events = Vec::new();
        for e in engines.iter_mut() {
            all_events.extend(e.periodic_tick());
        }
        dispatch_events(engines, all_events);
    }
}

fn tick_all_dispatch_selective_proposals(
    engines: &mut [ConsensusEngine],
    steps: usize,
    proposal_recipients: &[u8],
) {
    for _ in 0..steps {
        let mut all_events = Vec::new();
        for e in engines.iter_mut() {
            all_events.extend(e.periodic_tick());
        }
        dispatch_events_selective_proposals(engines, all_events, Some(proposal_recipients));
    }
}

/// Peers that see the proposal under sustained gossip loss: the round proposer
/// plus validator 0 (deterministic subset).
fn partial_proposal_recipients(height: u64, round: u32) -> Vec<u8> {
    let proposer = ValidatorSet::dev_proposer(height, round);
    if proposer == 0 {
        vec![0]
    } else {
        vec![proposer, 0]
    }
}

/// Tests that jump straight to a later height skip the real chain history, so
/// give the engine the previous-block commit a live node would hold. Without it
/// the engine (correctly) refuses to propose a block no peer would accept.
fn prime_last_commit(engine: &mut ConsensusEngine, height: u64) {
    if height < 2 {
        return;
    }
    let commit = (0..3u8)
        .map(|v| {
            let vote = Vote {
                vote_type: VoteType::Precommit,
                height: height - 1,
                round: 0,
                block_hash: engine.last_finalized_hash,
                validator: v,
            };
            SignedVote {
                signature: signing::sign_vote(
                    &qubit_core::dev_chain_id(),
                    &vote,
                    &keys::validator_keypair(v),
                ),
                vote,
            }
        })
        .collect();
    engine.set_last_commit(commit);
}

fn bootstrap_live_height(engines: &mut [ConsensusEngine], height: u64) {
    let proposer = ValidatorSet::dev_proposer(height, 0) as usize;
    for e in engines.iter_mut() {
        prime_last_commit(e, height);
    }
    let mut events = Vec::new();
    events.extend(engines[proposer].start_height(height));
    for (i, e) in engines.iter_mut().enumerate() {
        if i != proposer {
            events.extend(e.start_height(height));
        }
    }
    dispatch_events_selective_proposals(
        engines,
        events,
        Some(&partial_proposal_recipients(height, 0)),
    );
}

fn gossip_all_prevotes(engines: &mut [ConsensusEngine]) {
    let mut msgs = Vec::new();
    for engine in engines.iter() {
        for (id, vote) in &engine.prevotes {
            let signed = SignedVote {
                vote: vote.clone(),
                signature: signing::sign_vote(
                    &qubit_core::dev_chain_id(),
                    vote,
                    &keys::validator_keypair(*id),
                ),
            };
            if !msgs.iter().any(|existing: &ConsensusMessage| {
                matches!(
                    existing,
                    ConsensusMessage::Vote(s)
                        if s.vote.validator == *id
                            && s.vote.height == vote.height
                            && s.vote.round == vote.round
                            && s.vote.vote_type == vote.vote_type
                )
            }) {
                msgs.push(ConsensusMessage::Vote(signed));
            }
        }
    }
    for msg in msgs {
        for e in engines.iter_mut() {
            let _ = e.handle_message(msg.clone());
        }
    }
}

fn gossip_all_precommits(engines: &mut [ConsensusEngine]) {
    let mut msgs = Vec::new();
    for engine in engines.iter() {
        for (id, vote) in &engine.precommits {
            let signed = SignedVote {
                vote: vote.clone(),
                signature: signing::sign_vote(
                    &qubit_core::dev_chain_id(),
                    vote,
                    &keys::validator_keypair(*id),
                ),
            };
            if !msgs.iter().any(|existing: &ConsensusMessage| {
                matches!(
                    existing,
                    ConsensusMessage::Vote(s)
                        if s.vote.validator == *id
                            && s.vote.height == vote.height
                            && s.vote.round == vote.round
                            && s.vote.vote_type == vote.vote_type
                )
            }) {
                msgs.push(ConsensusMessage::Vote(signed));
            }
        }
    }
    for msg in msgs {
        for e in engines.iter_mut() {
            let _ = e.handle_message(msg.clone());
        }
    }
}

/// Drive the live round until validators form a 2+2 precommit split, then
/// return once every engine has advanced past `round`.
fn drive_past_split_precommit(engines: &mut [ConsensusEngine], height: u64, round: u32) {
    assert_eq!(
        engines[0].round(),
        round,
        "drive_past_split_precommit expects all engines at round {round}"
    );

    let recipients = partial_proposal_recipients(height, round);
    let missed = missed_proposal_validators(height, round);
    let nil = [0u8; 32];

    for _ in 0..(engines[0].propose_grace_ticks() + 4) {
        tick_all_dispatch_selective_proposals(engines, 1, &recipients);
    }
    for id in &missed {
        assert_eq!(
            engines[*id as usize].prevotes.get(id).map(|v| v.block_hash),
            Some(nil),
            "v{id} should nil-prevote without the proposal at round {round}"
        );
    }
    gossip_all_prevotes(engines);

    let mut saw_split = false;
    for _ in 0..40 {
        tick_all_dispatch(engines, 1);
        if engines.iter().all(|e| e.round() == round) {
            let block_pc = engines
                .iter()
                .filter(|e| {
                    e.precommits
                        .get(&e.validator_id())
                        .map(|v| v.block_hash)
                        .is_some_and(|h| h != nil)
                })
                .count();
            let nil_pc = engines
                .iter()
                .filter(|e| e.precommits.get(&e.validator_id()).map(|v| v.block_hash) == Some(nil))
                .count();
            // A 2/2 prevote split must NOT turn into a 2/2 precommit split:
            // nobody may lock on a block without seeing a prevote quorum for it,
            // so everyone precommits nil and the round simply advances.
            if block_pc == 0 && nil_pc == 4 {
                saw_split = true;
                break;
            }
        }
    }
    assert!(
        saw_split,
        "expected an all-nil precommit at height {height} round {round}"
    );
    advance_past_irreconcilable_split(engines, height, round);
}

fn advance_past_irreconcilable_split(engines: &mut [ConsensusEngine], height: u64, round: u32) {
    gossip_all_precommits(engines);
    let next_recipients = partial_proposal_recipients(height, round + 1);
    for _ in 0..60 {
        if engines.iter().all(|e| e.round() > round) {
            return;
        }
        let mut all_events = Vec::new();
        for e in engines.iter_mut() {
            all_events.extend(e.periodic_tick());
        }
        dispatch_events_selective_proposals(engines, all_events, Some(&next_recipients));
    }
    panic!(
        "failed to advance past irreconcilable split at round {round}; rounds={:?}",
        engines.iter().map(|e| e.round()).collect::<Vec<_>>()
    );
}

fn missed_proposal_validators(height: u64, round: u32) -> Vec<u8> {
    let recipients = partial_proposal_recipients(height, round);
    (0..4u8).filter(|id| !recipients.contains(id)).collect()
}

/// Deterministic setup for round 0 at `height`: proposer plus validator 0 see
/// the proposal; the rest nil-prevote; all prevotes cross-delivered.
fn setup_round0_split_prevotes(engines: &mut [ConsensusEngine], height: u64) {
    bootstrap_live_height(engines, height);

    let nil = [0u8; 32];
    for id in missed_proposal_validators(height, 0) {
        for _ in 0..(engines[0].propose_grace_ticks() + 2) {
            let _ = engines[id as usize].periodic_tick();
        }
        assert_eq!(
            engines[id as usize].prevotes.get(&id).map(|v| v.block_hash),
            Some(nil),
            "v{id} should nil-prevote without the proposal"
        );
    }

    let prevote_msgs: Vec<_> = (0..4u8)
        .filter_map(|id| {
            engines[id as usize].prevotes.get(&id).map(|vote| {
                ConsensusMessage::Vote(SignedVote {
                    vote: vote.clone(),
                    signature: signing::sign_vote(
                        &qubit_core::dev_chain_id(),
                        vote,
                        &keys::validator_keypair(id),
                    ),
                })
            })
        })
        .collect();
    for msg in prevote_msgs {
        for e in engines.iter_mut() {
            let _ = e.handle_message(msg.clone());
        }
    }

    for _ in 0..20 {
        let mut all_events = Vec::new();
        for e in engines.iter_mut() {
            all_events.extend(e.periodic_tick());
        }
        dispatch_events(engines, all_events);
    }

    for _ in 0..80 {
        if engines
            .iter()
            .all(|e| e.precommits.contains_key(&e.validator_id()))
        {
            break;
        }
        tick_all_dispatch(engines, 1);
    }

    // Delivering every precommit completes a nil quorum, so the round advances
    // on its own. What matters is that the 2/2 prevote split did NOT produce a
    // lock: nobody precommits a block without seeing a prevote quorum for it.
    let precommit_msgs: Vec<_> = (0..4u8)
        .flat_map(|id| {
            engines[id as usize].precommits.get(&id).map(|vote| {
                ConsensusMessage::Vote(SignedVote {
                    vote: vote.clone(),
                    signature: signing::sign_vote(
                        &qubit_core::dev_chain_id(),
                        vote,
                        &keys::validator_keypair(id),
                    ),
                })
            })
        })
        .collect();
    assert_eq!(
        precommit_msgs.len(),
        4,
        "every validator precommits after the timeout"
    );
    assert!(
        precommit_msgs.iter().all(|m| matches!(
            m,
            ConsensusMessage::Vote(s) if s.vote.block_hash == nil
        )),
        "a 2/2 prevote split must end in all-nil precommits at height {height} round 0"
    );
    for msg in precommit_msgs {
        for e in engines.iter_mut() {
            let _ = e.handle_message(msg.clone());
        }
    }
    for e in engines.iter() {
        assert!(
            e.locked_block_hash.is_none(),
            "validator {} must not lock without a prevote quorum",
            e.validator_id()
        );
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

struct DelayedMsg {
    deliver_at: usize,
    msg: ConsensusMessage,
}

struct TestRng {
    state: u64,
}

impl TestRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_delay_steps(&mut self, max: u32) -> u32 {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1);
        if max == 0 {
            return 0;
        }
        ((self.state >> 32) as u32) % (max + 1)
    }
}

fn consensus_until<F>(
    engines: &mut [ConsensusEngine],
    start_height: bool,
    max_steps: usize,
    done: &mut F,
) where
    F: FnMut(&[ConsensusEngine]) -> bool,
{
    consensus_until_inner(engines, start_height, max_steps, 0, 0, None, done);
}

fn consensus_with_jitter_after_height_until<F>(
    engines: &mut [ConsensusEngine],
    start_height: bool,
    max_steps: usize,
    jitter_after_height: u64,
    max_delay_steps: u32,
    seed: u64,
    done: &mut F,
) where
    F: FnMut(&[ConsensusEngine]) -> bool,
{
    consensus_until_inner(
        engines,
        start_height,
        max_steps,
        max_delay_steps,
        seed,
        Some(jitter_after_height),
        done,
    );
}

fn consensus_until_inner<F>(
    engines: &mut [ConsensusEngine],
    start_height: bool,
    max_steps: usize,
    max_delay_steps: u32,
    seed: u64,
    jitter_after_height: Option<u64>,
    done: &mut F,
) where
    F: FnMut(&[ConsensusEngine]) -> bool,
{
    let mut rng = TestRng::new(seed);
    let mut delayed: Vec<DelayedMsg> = Vec::new();

    fn enqueue(
        rng: &mut TestRng,
        delayed: &mut Vec<DelayedMsg>,
        step: usize,
        max_delay_steps: u32,
        msg: ConsensusMessage,
    ) {
        if max_delay_steps == 0 {
            delayed.push(DelayedMsg {
                deliver_at: step,
                msg,
            });
        } else {
            let wait = rng.next_delay_steps(max_delay_steps) as usize;
            delayed.push(DelayedMsg {
                deliver_at: step + wait,
                msg,
            });
        }
    }

    fn current_height(engines: &[ConsensusEngine]) -> u64 {
        engines
            .iter()
            .map(|e| e.finalized_height())
            .max()
            .unwrap_or(0)
    }

    fn effective_delay(
        engines: &[ConsensusEngine],
        jitter_after_height: Option<u64>,
        max_delay_steps: u32,
    ) -> u32 {
        match jitter_after_height {
            Some(threshold) if current_height(engines) < threshold => 0,
            _ => max_delay_steps,
        }
    }

    let mut ready: Vec<ConsensusMessage> = Vec::new();
    if start_height {
        let startup_delay = effective_delay(engines, jitter_after_height, max_delay_steps);
        let mut side_effects = Vec::new();
        for e in engines.iter_mut() {
            let events = e.start_height(1);
            let (broadcasts, rest) = collect_all_events(events);
            for msg in broadcasts {
                enqueue(&mut rng, &mut delayed, 0, startup_delay, msg);
            }
            side_effects.extend(rest);
        }
        dispatch_events(engines, side_effects);
    }

    for step in 0..max_steps {
        if done(engines) {
            return;
        }
        let step_delay = effective_delay(engines, jitter_after_height, max_delay_steps);

        let mut still_delayed = Vec::new();
        for dm in delayed.drain(..) {
            if dm.deliver_at <= step {
                ready.push(dm.msg);
            } else {
                still_delayed.push(dm);
            }
        }
        delayed = still_delayed;

        if ready.is_empty() {
            let mut side_effects = Vec::new();
            for e in engines.iter_mut() {
                for _ in 0..super::PROPOSE_GRACE_TICKS {
                    let events = e.periodic_tick();
                    let (broadcasts, rest) = collect_all_events(events);
                    for msg in broadcasts {
                        enqueue(&mut rng, &mut delayed, step, step_delay, msg);
                    }
                    side_effects.extend(rest);
                }
            }
            dispatch_events(engines, side_effects);
        }
        let mut side_effects = Vec::new();
        for msg in std::mem::take(&mut ready) {
            for e in engines.iter_mut() {
                let events = e.handle_message(msg.clone());
                let (broadcasts, rest) = collect_all_events(events);
                for out in broadcasts {
                    enqueue(&mut rng, &mut delayed, step + 1, step_delay, out);
                }
                side_effects.extend(rest);
            }
        }
        dispatch_events(engines, side_effects);
        if ready.is_empty() && step % 5 == 4 {
            let mut side_effects = Vec::new();
            for e in engines.iter_mut() {
                for _ in 0..super::PROPOSE_GRACE_TICKS {
                    let events = e.periodic_tick();
                    let (broadcasts, rest) = collect_all_events(events);
                    for msg in broadcasts {
                        enqueue(&mut rng, &mut delayed, step, step_delay, msg);
                    }
                    side_effects.extend(rest);
                }
            }
            dispatch_events(engines, side_effects);
        }
    }
}

#[test]
fn sustained_jitter_over_many_heights_produces_no_equivocation() {
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    let jitter_after_height = 80u64;
    let target_height = jitter_after_height + 60;
    consensus_with_jitter_after_height_until(
        &mut engines,
        true,
        150_000,
        jitter_after_height,
        8,
        0xC0FFEE_u64,
        &mut |engines| {
            engines
                .iter()
                .filter(|e| e.finalized_height() >= target_height)
                .count()
                >= QUORUM
        },
    );

    assert!(
        engines
            .iter()
            .filter(|e| e.finalized_height() >= target_height)
            .count()
            >= QUORUM,
        "jittered cluster should finalize at least {target_height} blocks"
    );
    for e in &engines {
        assert!(
            e.pending_evidence.is_empty(),
            "validator {} must not queue equivocation evidence during sustained jitter run",
            e.validator_id()
        );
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
    assert_eq!(ValidatorSet::dev_proposer(5, 0), 1);
    assert_eq!(ValidatorSet::dev_proposer(5, 1), 2);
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

    // One validator ahead is not enough to move us...
    lagging.handle_message(ConsensusMessage::Vote(vote));
    assert_eq!(
        lagging.round(),
        0,
        "a single validator must not move a node"
    );

    // ...a second distinct validator at the same round is.
    let second = Vote {
        vote_type: VoteType::Prevote,
        height: 1,
        round: 3,
        block_hash: [0u8; 32],
        validator: 2,
    };
    let sig = signing::sign_vote(
        &qubit_core::dev_chain_id(),
        &second,
        &keys::validator_keypair(2),
    );
    lagging.handle_message(ConsensusMessage::Vote(SignedVote {
        vote: second,
        signature: sig,
    }));
    assert_eq!(
        lagging.round(),
        3,
        "lagging validator should jump once two validators are ahead"
    );
}

#[test]
fn the_same_validator_twice_does_not_count_as_two() {
    let (state, genesis) = dev_genesis();
    let mut lagging = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    lagging.start_height(1);
    for round in [3u32, 4, 5] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round,
            block_hash: [0u8; 32],
            validator: 1,
        };
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(1),
        );
        lagging.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }
    assert_eq!(lagging.round(), 0);
}

#[test]
fn skip_target_is_the_round_two_validators_have_reached() {
    let (state, genesis) = dev_genesis();
    let mut lagging = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    lagging.start_height(1);
    // Validator 1 is at round 9, validator 2 only at round 4: the highest round
    // that two validators have reached is 4, so we go there, not to 9.
    for (validator, round) in [(1u8, 9u32), (2u8, 4u32)] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round,
            block_hash: [0u8; 32],
            validator,
        };
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(validator),
        );
        lagging.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }
    assert_eq!(lagging.round(), 4);
}

fn signed_prevote_at_round(round: u32) -> (ConsensusEngine, SignedVote) {
    let (state, genesis) = dev_genesis();
    let lagging = ConsensusEngine::with_dev_genesis(0, state.clone(), &genesis);
    let mut ahead = ConsensusEngine::with_dev_genesis(1, state, &genesis);
    ahead.start_height(1);
    ahead.enter_round(round);
    let vote = ahead
        .cast_prevote()
        .into_iter()
        .find_map(|e| match e {
            ConsensusEvent::Broadcast(ConsensusMessage::Vote(v)) => Some(v),
            _ => None,
        })
        .expect("ahead should broadcast prevote");
    (lagging, vote)
}

/// A vote with a forged signature must not move the round, even though its
/// round number is higher than ours.
#[test]
fn forged_higher_round_vote_does_not_change_round() {
    let (mut lagging, mut vote) = signed_prevote_at_round(3);
    lagging.start_height(1);
    // Signed for round 3, now claims round 5: the signature no longer matches.
    vote.vote.round = 5;

    let events = lagging.handle_message(ConsensusMessage::Vote(vote));

    assert_eq!(lagging.round(), 0, "forged vote must not advance the round");
    assert!(events.is_empty(), "forged vote must not cause any output");
}

/// Even a correctly signed vote cannot pull us arbitrarily far ahead.
#[test]
fn authenticated_vote_far_beyond_lookahead_is_ignored() {
    let (mut lagging, vote) = signed_prevote_at_round(MAX_ROUND_LOOKAHEAD + 10);
    lagging.start_height(1);

    let events = lagging.handle_message(ConsensusMessage::Vote(vote));

    assert_eq!(lagging.round(), 0);
    assert!(events.is_empty());
}

/// A vote claiming to be from a validator index that does not exist is dropped
/// without touching state.
#[test]
fn vote_from_unknown_validator_does_not_change_round() {
    let (mut lagging, mut vote) = signed_prevote_at_round(3);
    lagging.start_height(1);
    vote.vote.validator = 200;

    let events = lagging.handle_message(ConsensusMessage::Vote(vote));

    assert_eq!(lagging.round(), 0);
    assert!(events.is_empty());
}

#[test]
#[ignore = "in-process harness omits validator 3 engine while state still counts it active; pre-fix false liveness via prevote flip"]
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
    let tx_body = Transaction::transfer(sender.public.0, recipient, 50, 0);
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };

    for e in engines.iter_mut() {
        e.submit_transaction(signed.clone()).unwrap();
    }

    continue_consensus_until(&mut engines, |engines| {
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        engines
            .iter()
            .filter(|e| {
                e.state()
                    .account(&recipient)
                    .map(|a| a.balance == DEV_GENESIS_BALANCE + 50)
                    .unwrap_or(false)
            })
            .count()
            >= 3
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

    for e in [&mut proposer, &mut voter0, &mut voter2] {
        prime_last_commit(e, 5);
    }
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
    let tx_body = Transaction::transfer(sender.public.0, recipient, 100, 0);
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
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
    let tx_body = Transaction::transfer(sender.public.0, recipient, 100, 0);
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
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
        &qubit_core::dev_chain_id(),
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
    let sig_a = signing::sign_vote(
        &qubit_core::dev_chain_id(),
        &vote_a,
        &keys::validator_keypair(equiv),
    );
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
    let sig_b = signing::sign_vote(
        &qubit_core::dev_chain_id(),
        &vote_b,
        &keys::validator_keypair(equiv),
    );
    engine.handle_message(ConsensusMessage::Vote(SignedVote {
        vote: vote_b,
        signature: sig_b,
    }));

    assert_eq!(
        engine.state().validator_bonded_stake(equiv).unwrap(),
        DEV_TESTNET_BOND_AMOUNT,
        "local observation must not slash bonds"
    );

    let mut block = engine
        .build_proposal_block()
        .expect("proposal with evidence");
    assert_eq!(block.evidence.len(), 1);
    // Attach a valid commit certificate (all four validators precommit for
    // this proposal). `equiv` is still active at cert-verification time.
    let proposal_hash = block.proposal_hash();
    let mut mask = qubit_core::ValidatorBitmap::empty(4);
    let mut cert = Vec::new();
    for vid in 0u8..VALIDATOR_COUNT as u8 {
        let precommit = Vote {
            vote_type: VoteType::Precommit,
            height: block.header.height,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        };
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &precommit,
            &keys::validator_keypair(vid),
        );
        cert.push(SignedVote {
            vote: precommit,
            signature: sig,
        });
        mask.set(vid as usize);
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
            protocol_version: 1,
            height: 1,
            prev_hash: genesis.hash(),
            state_root: [0u8; 32],
            proposer: ValidatorSet::dev_proposer(1, 0),
            timestamp: 1,
        },
        transactions: Vec::new(),
        evidence: Vec::new(),
        last_commit_precommits: Vec::new(),
        commit_participants: Default::default(),
        commit_precommits: Vec::new(),
    };
    block.header.state_root = state.preview_state_root_after_proposal(&block).unwrap();
    let proposal_hash = block.proposal_hash();
    let mut mask = qubit_core::ValidatorBitmap::empty(4);
    let mut cert = Vec::new();
    for vid in 0u8..VALIDATOR_COUNT as u8 {
        let precommit = Vote {
            vote_type: VoteType::Precommit,
            height: 1,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        };
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &precommit,
            &keys::validator_keypair(vid),
        );
        cert.push(SignedVote {
            vote: precommit,
            signature: sig,
        });
        mask.set(vid as usize);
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
    forged.commit_participants.clear(0);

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
    assert!(
        events.is_empty(),
        "unbacked participation claim must be rejected"
    );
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
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(vid),
        );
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
    let bad_sig = signing::sign_vote(
        &qubit_core::dev_chain_id(),
        &forged_vote,
        &keys::validator_keypair(0),
    );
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

    assert_eq!(
        node.finalized_height(),
        1,
        "honest catch-up block must apply"
    );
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
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(peer),
        );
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
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(peer),
        );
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
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(peer),
        );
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
    for peer in [1u8, 2u8] {
        let ahead_vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 2,
            block_hash: nil,
            validator: peer,
        };
        let ahead_sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &ahead_vote,
            &keys::validator_keypair(peer),
        );
        let _ = victim.handle_message(ConsensusMessage::Vote(SignedVote {
            vote: ahead_vote,
            signature: ahead_sig,
        }));
    }

    // Must follow network round advancement (not stall waiting on local round-0 quorum).
    assert_eq!(victim.round(), 2, "victim should jump to network round");
}

#[test]
fn steady_state_block_prevote_then_timeout_does_not_equivocate() {
    let (state, genesis) = dev_genesis();
    let height = 1283u64;
    let proposer_id = ValidatorSet::dev_proposer(height, 0);
    let mut proposer = ConsensusEngine::with_dev_genesis(proposer_id, state.clone(), &genesis);
    let mut victim = ConsensusEngine::with_dev_genesis(2, state, &genesis);

    prime_last_commit(&mut proposer, height);
    prime_last_commit(&mut victim, height);
    victim.start_height(height);
    let proposal_msg = collect_broadcasts(proposer.start_height(height))
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("proposer emits proposal");
    let _ = victim.handle_message(proposal_msg);
    let block_prevote = victim.prevotes.get(&2).map(|v| v.block_hash);
    assert!(
        block_prevote.is_some() && block_prevote != Some([0u8; 32]),
        "victim should have block-prevoted before timeout"
    );

    // Peers nil-prevote so block quorum is unreachable but nil quorum is not
    // yet met — the steady-state race on real machines.
    for peer in [0u8, 1u8] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height,
            round: 0,
            block_hash: [0u8; 32],
            validator: peer,
        };
        let sig = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(peer),
        );
        let _ = victim.handle_message(ConsensusMessage::Vote(SignedVote {
            vote,
            signature: sig,
        }));
    }

    for _ in 0..(super::PROPOSE_GRACE_TICKS + 6) {
        let _ = victim.periodic_tick();
    }

    assert!(
        victim.pending_evidence.is_empty(),
        "block prevote followed by timeout must not queue equivocation evidence"
    );
    assert_eq!(
        victim.prevotes.get(&2).map(|v| v.block_hash),
        block_prevote,
        "victim must retain its original block prevote after timeout"
    );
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
    assert!(!unsigned.verify(
        &qubit_core::dev_chain_id(),
        &ValidatorSetKeys::dev_derived()
    ));
    engine.handle_message(ConsensusMessage::Proposal(unsigned));
    assert!(engine.proposal.is_none());
}

/// Regression for the silent network-wide stall on the real Hetzner cluster:
/// uneven proposal delivery splits prevotes; block precommits from the proposer
/// pair pull nil-prevoters into Precommit where they nil-precommit; the round
/// ends with 2 block + 2 nil precommits (quorum=3). The fix advances the round
/// instead of deadlocking, and the height eventually finalizes.
#[test]
fn split_precommit_advances_round_and_finalizes() {
    let height = 1u64;
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    setup_round0_split_prevotes(&mut engines, height);
    advance_past_irreconcilable_split(&mut engines, height, 0);
    assert!(
        engines.iter().all(|e| e.round() >= 1),
        "split precommit must advance past round 0, got {:?}",
        engines.iter().map(|e| e.round()).collect::<Vec<_>>()
    );

    continue_consensus_until(&mut engines, |engines| {
        engines
            .iter()
            .filter(|e| e.finalized_height() >= height)
            .count()
            >= QUORUM
    });
    assert!(
        engines
            .iter()
            .filter(|e| e.finalized_height() >= height)
            .count()
            >= QUORUM,
        "quorum must finalize height {height} after round advance"
    );
    for e in &engines {
        assert!(
            e.pending_evidence.is_empty(),
            "validator {} must not equivocate across round advance",
            e.validator_id()
        );
    }
}

/// Round advance after an irreconcilable precommit split must allow fresh votes
/// at the new round without re-signing at the deadlocked round.
#[test]
fn split_precommit_round_advance_allows_new_round_votes_without_equivocation() {
    let height = 1u64;
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    setup_round0_split_prevotes(&mut engines, height);
    advance_past_irreconcilable_split(&mut engines, height, 0);
    let round_after = engines[0].round();
    assert!(round_after >= 1, "must leave deadlocked round 0");

    // New-round votes must exist; old round maps were cleared on enter_round.
    for e in &engines {
        assert!(
            e.signed_prevotes
                .values()
                .all(|v| v.vote.round >= round_after),
            "validator {} must not retain signed prevotes from deadlocked rounds",
            e.validator_id()
        );
        assert!(
            e.signed_precommits
                .values()
                .all(|v| v.vote.round >= round_after),
            "validator {} must not retain signed precommits from deadlocked rounds",
            e.validator_id()
        );
    }

    tick_all_dispatch(&mut engines, 40);
    for e in &engines {
        assert!(
            e.pending_evidence.is_empty(),
            "validator {} must not queue equivocation after round advance",
            e.validator_id()
        );
    }
}

/// Sustained partial proposal delivery across consecutive rounds must not
/// livelock: each split advances the round, and full delivery eventually
/// finalizes the height.
#[test]
fn repeated_split_precommit_eventually_finalizes_height() {
    let height = 1u64;
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    setup_round0_split_prevotes(&mut engines, height);
    advance_past_irreconcilable_split(&mut engines, height, 0);
    assert!(
        engines[0].round() >= 1,
        "round 0 split must advance before repeated splits"
    );

    for _ in 1..3 {
        // Rounds can advance by more than one per split now that a stalled
        // round ends in a nil quorum, so follow the network instead of counting.
        let round = engines[0].round();
        assert!(
            engines.iter().all(|e| e.round() == round),
            "all engines should start the split attempt in the same round"
        );
        drive_past_split_precommit(&mut engines, height, round);
    }
    assert!(
        engines[0].round() >= 3,
        "three consecutive splits must advance through rounds 0..2"
    );

    continue_consensus_until(&mut engines, |engines| {
        engines
            .iter()
            .filter(|e| e.finalized_height() >= height)
            .count()
            >= QUORUM
    });
    assert!(
        engines
            .iter()
            .filter(|e| e.finalized_height() >= height)
            .count()
            >= QUORUM,
        "must finalize height {height} after repeated splits and recovery"
    );
    for e in &engines {
        assert!(
            e.pending_evidence.is_empty(),
            "validator {} must not equivocate during repeated split recovery",
            e.validator_id()
        );
    }
}

// --- Signing journal (gap D4) ---------------------------------------------

struct FailingJournal;

impl VoteJournal for FailingJournal {
    fn record(&mut self, _: &qubit_core::VoteRecord) -> Result<(), String> {
        Err("disk full".into())
    }

    fn record_proposal(&mut self, _: &qubit_core::ProposalRecord) -> Result<(), String> {
        Err("disk full".into())
    }
}

fn fresh_engine(validator: ValidatorId) -> ConsensusEngine {
    let (state, genesis) = dev_genesis();
    ConsensusEngine::with_dev_genesis(validator, state, &genesis)
}

#[test]
fn engine_refuses_to_sign_when_the_journal_cannot_save() {
    let mut engine = fresh_engine(0);
    engine.set_vote_journal(Box::new(FailingJournal));
    engine.start_height(1);

    let events = engine.cast_prevote();

    assert!(collect_broadcasts(events).is_empty());
    assert!(engine.prevotes.is_empty(), "recorded a vote it never saved");
}

#[test]
fn a_proposal_is_journaled_and_a_different_block_for_the_round_is_refused() {
    let mut engine = fresh_engine(0);
    engine.start_height(1);
    let (h, r) = (engine.height, engine.round);
    assert!(engine.commit_to_proposal([1; 32]));
    assert!(
        engine.commit_to_proposal([1; 32]),
        "the same block again is fine"
    );
    assert!(!engine.commit_to_proposal([2; 32]), "a second block is not");
    // A restart keeps the decision.
    let mut restarted = fresh_engine(0);
    restarted.start_height(1);
    restarted.restore_proposal_records([qubit_core::ProposalRecord {
        height: h,
        round: r,
        block_hash: [1; 32],
    }]);
    assert!(!restarted.commit_to_proposal([2; 32]));
    assert!(restarted.commit_to_proposal([1; 32]));
}

#[test]
fn engine_refuses_to_sign_a_proposal_when_the_journal_cannot_save() {
    let mut engine = fresh_engine(0);
    engine.set_vote_journal(Box::new(FailingJournal));
    engine.start_height(1);
    let block = engine.build_proposal_block().expect("a block to propose");
    assert!(engine.sign_proposal(block).is_none());
}

#[test]
fn nothing_is_signed_at_a_height_whose_rules_this_build_does_not_have() {
    use qubit_core::protocol::{ProtocolSchedule, SUPPORTED_PROTOCOL_VERSION};
    let (state, _) = qubit_core::dev_genesis();
    let schedule =
        ProtocolSchedule::new(vec![(0, 1), (3, SUPPORTED_PROTOCOL_VERSION + 1)]).unwrap();
    let state = state.with_protocol_schedule(schedule);
    let genesis = qubit_core::genesis_block(&state);
    let mut engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    engine.start_height(2);
    assert!(engine.commit_to_vote(VoteType::Prevote, [1; 32]).is_some());
    assert!(engine.commit_to_proposal([1; 32]));

    // Move the engine to the unsupported height without the normal entry path,
    // which also stays quiet, to show the gate on its own.
    engine.height = 3;
    engine.round = 0;
    assert!(engine.commit_to_vote(VoteType::Prevote, [2; 32]).is_none());
    assert!(engine
        .commit_to_vote(VoteType::Precommit, [2; 32])
        .is_none());
    assert!(!engine.commit_to_proposal([2; 32]));
    assert!(engine.rebroadcast_pending().is_empty());
}

#[test]
fn re_entering_a_round_keeps_the_original_vote() {
    let mut engine = fresh_engine(0);
    engine.start_height(1);

    assert_eq!(
        engine.commit_to_vote(VoteType::Prevote, [1; 32]),
        Some([1; 32])
    );
    // Halt/resume and sync paths re-enter the same round, which wipes the
    // per-round maps but must not wipe what was already signed.
    engine.enter_round(0);
    assert_eq!(
        engine.commit_to_vote(VoteType::Prevote, [2; 32]),
        Some([1; 32])
    );
    // A different round or vote type is a different slot.
    assert_eq!(
        engine.commit_to_vote(VoteType::Precommit, [3; 32]),
        Some([3; 32])
    );
    engine.enter_round(1);
    assert_eq!(
        engine.commit_to_vote(VoteType::Prevote, [2; 32]),
        Some([2; 32])
    );
}

#[test]
fn restored_records_decide_the_vote_after_a_restart() {
    let mut engine = fresh_engine(0);
    engine.restore_vote_records([
        qubit_core::VoteRecord {
            slot: qubit_core::VoteSlot {
                height: 1,
                round: 0,
                vote_type: VoteType::Prevote,
            },
            block_hash: [5; 32],
        },
        // Already-final heights are ignored.
        qubit_core::VoteRecord {
            slot: qubit_core::VoteSlot {
                height: 0,
                round: 0,
                vote_type: VoteType::Prevote,
            },
            block_hash: [6; 32],
        },
    ]);
    engine.start_height(1);

    // With no proposal the engine would normally prevote nil.
    let votes = collect_broadcasts(engine.cast_prevote());

    match &votes[..] {
        [ConsensusMessage::Vote(v)] => assert_eq!(v.vote.block_hash, [5; 32]),
        other => panic!("expected one prevote, got {other:?}"),
    }
}

#[test]
fn finalizing_a_height_forgets_its_vote_records() {
    let mut engine = fresh_engine(0);
    engine.start_height(1);
    engine.commit_to_vote(VoteType::Prevote, [1; 32]);
    engine.finalized_height = 1;

    engine.prune_vote_slots();

    assert!(engine.vote_slots.is_empty());
}

// --- Locking (gaps D2, D3) --------------------------------------------------

/// A proposal for round 1 from the real proposer, built on a fresh engine.
fn round_one_proposal(height: u64) -> (ConsensusMessage, [u8; 32]) {
    let (state, genesis) = dev_genesis();
    let proposer_id = ValidatorSet::dev_proposer(height, 1);
    let mut proposer = ConsensusEngine::with_dev_genesis(proposer_id, state, &genesis);
    prime_last_commit(&mut proposer, height);
    proposer.start_height(height);
    let events = proposer.sync_to_round(1);
    let msg = collect_broadcasts(events)
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("round 1 proposer emits a proposal");
    let hash = match &msg {
        ConsensusMessage::Proposal(p) => p.block.proposal_hash(),
        _ => unreachable!(),
    };
    (msg, hash)
}

#[test]
fn a_locked_validator_prevotes_nil_for_a_different_block() {
    let height = 1u64;
    let (msg, proposed) = round_one_proposal(height);
    let (state, genesis) = dev_genesis();
    let mut locked = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    locked.start_height(height);
    // Locked on some other block in round 0.
    locked.locked_round = Some(0);
    locked.locked_block_hash = Some([0xAA; 32]);
    locked.sync_to_round(1);
    locked.handle_message(msg);
    let pv = locked.prevotes.get(&0).map(|v| v.block_hash);
    assert_ne!(
        pv,
        Some(proposed),
        "must not prevote a block that conflicts with the lock"
    );
    assert_eq!(pv, Some([0u8; 32]));
}

#[test]
fn an_unlocked_validator_prevotes_the_proposed_block() {
    let height = 1u64;
    let (msg, proposed) = round_one_proposal(height);
    let (state, genesis) = dev_genesis();
    let mut free = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    free.start_height(height);
    free.sync_to_round(1);
    free.handle_message(msg);
    assert_eq!(free.prevotes.get(&0).map(|v| v.block_hash), Some(proposed));
}

#[test]
fn a_late_proposal_does_not_make_a_validator_precommit_a_block() {
    let height = 1u64;
    let (msg, _) = round_one_proposal(height);
    let (state, genesis) = dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    e.start_height(height);
    e.sync_to_round(1);
    e.step = ConsensusStep::Precommit;
    e.handle_message(msg);
    assert!(
        e.precommits.get(&0).is_none() && e.locked_block_hash.is_none(),
        "no prevote quorum was seen, so no block precommit and no lock"
    );
}

#[test]
fn a_restart_keeps_the_lock_from_the_journal() {
    use qubit_core::{VoteRecord, VoteSlot};
    let (state, genesis) = dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    e.restore_vote_records([VoteRecord {
        slot: VoteSlot {
            height: 1,
            round: 3,
            vote_type: VoteType::Precommit,
        },
        block_hash: [0xBB; 32],
    }]);
    assert_eq!(e.locked_block_hash, Some([0xBB; 32]));
    assert_eq!(e.locked_round, Some(3));
}

#[test]
fn locks_do_not_carry_into_the_next_height() {
    let (state, genesis) = dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    e.start_height(1);
    e.locked_round = Some(0);
    e.locked_block_hash = Some([0xAA; 32]);
    e.start_height(2);
    assert!(e.locked_block_hash.is_none() && e.locked_block.is_none());
}

// A node can be killed after it voted at height H+1 but before the block at H
// reached disk. On restart disk says "finalized H-1", the node re-syncs H, and
// only then enters H+1. The precommit it signed at H+1 must still lock it there.
#[test]
fn a_lock_from_the_journal_survives_re_syncing_the_block_below_it() {
    use qubit_core::{VoteRecord, VoteSlot};
    let (state, genesis) = dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    e.restore_vote_records([VoteRecord {
        slot: VoteSlot {
            height: 2,
            round: 1,
            vote_type: VoteType::Precommit,
        },
        block_hash: [0xCC; 32],
    }]);
    e.start_height(1);
    assert!(
        e.locked_block_hash.is_none(),
        "no precommit was signed at height 1"
    );

    e.start_height(2);

    assert_eq!(e.locked_block_hash, Some([0xCC; 32]));
    assert_eq!(e.locked_round, Some(1));
}

#[test]
fn a_nil_precommit_in_the_journal_does_not_lock_the_next_height() {
    use qubit_core::{VoteRecord, VoteSlot};
    let (state, genesis) = dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    e.restore_vote_records([VoteRecord {
        slot: VoteSlot {
            height: 2,
            round: 0,
            vote_type: VoteType::Precommit,
        },
        block_hash: [0u8; 32],
    }]);
    e.start_height(2);
    assert!(e.locked_block_hash.is_none());
}

// A vote journaled before the crash is the answer for that slot after it, even
// when the engine only reaches that height after re-syncing.
#[test]
fn a_journaled_vote_is_reused_after_re_syncing_to_its_height() {
    use qubit_core::{VoteRecord, VoteSlot};
    let (state, genesis) = dev_genesis();
    let mut e = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    e.restore_vote_records([VoteRecord {
        slot: VoteSlot {
            height: 2,
            round: 0,
            vote_type: VoteType::Prevote,
        },
        block_hash: [0xDD; 32],
    }]);
    e.start_height(2);
    assert_eq!(
        e.commit_to_vote(VoteType::Prevote, [0xEE; 32]),
        Some([0xDD; 32])
    );
}

#[test]
fn an_engine_halts_at_a_protocol_version_it_does_not_implement() {
    use qubit_core::protocol::{ProtocolSchedule, SUPPORTED_PROTOCOL_VERSION};
    let (state, _) = qubit_core::dev_genesis();
    let schedule =
        ProtocolSchedule::new(vec![(0, 1), (3, SUPPORTED_PROTOCOL_VERSION + 1)]).unwrap();
    let state = state.with_protocol_schedule(schedule);
    // The schedule is part of state, so genesis has to commit to it.
    let genesis = qubit_core::genesis_block(&state);
    let mut engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);

    // Below the activation height the engine runs as usual.
    assert!(!engine.start_height(2).is_empty());
    // At it, the engine must not propose or vote under rules it lacks.
    assert!(
        engine.start_height(3).is_empty(),
        "no votes or proposals past an unsupported activation height"
    );
}

fn transfer_of(value: u128, nonce: u64) -> SignedTransaction {
    let sender = dev_keypair(0);
    let body = Transaction::transfer(
        sender.public.0,
        Address::from_public_key(&dev_keypair(1).public.0),
        value,
        nonce,
    );
    let sig = sender.sign(&body.signing_bytes(&qubit_core::dev_chain_id()));
    SignedTransaction {
        tx: body,
        signature: sig.0,
    }
}

#[test]
fn two_transfers_with_the_same_nonce_do_not_stop_a_proposal() {
    let (state, genesis) = dev_genesis();
    let mut engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    engine.start_height(1);
    // Each is valid alone; only one can run.
    engine.submit_transaction(transfer_of(10, 0)).unwrap();
    engine.submit_transaction(transfer_of(20, 0)).unwrap();

    let block = engine
        .build_proposal_block()
        .expect("a conflicting pair must not block the proposal");
    assert_eq!(
        block.transactions.len(),
        1,
        "only one of the pair can be included"
    );
}

fn engine_with_limits(limits: mempool::MempoolLimits) -> ConsensusEngine {
    let (state, genesis) = dev_genesis();
    let mut engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    engine.start_height(1);
    engine.mempool_limits = limits;
    engine
}

#[test]
fn one_sender_cannot_fill_the_pool() {
    let mut engine = engine_with_limits(mempool::MempoolLimits {
        max_per_sender: 3,
        ..mempool::MempoolLimits::DEFAULT
    });
    for value in 1..=3 {
        engine.submit_transaction(transfer_of(value, 0)).unwrap();
    }
    let err = engine.submit_transaction(transfer_of(4, 0)).unwrap_err();
    assert!(
        matches!(err, qubit_core::CoreError::MempoolRefused(_)),
        "{err:?}"
    );
    assert_eq!(engine.mempool().len(), 3);
}

#[test]
fn a_full_pool_refuses_a_newcomer_that_pays_no_more() {
    let mut engine = engine_with_limits(mempool::MempoolLimits {
        max_txs: 2,
        ..mempool::MempoolLimits::DEFAULT
    });
    engine.submit_transaction(transfer_of(1, 0)).unwrap();
    engine.submit_transaction(transfer_of(2, 0)).unwrap();
    let err = engine.submit_transaction(transfer_of(3, 0)).unwrap_err();
    assert!(
        matches!(err, qubit_core::CoreError::MempoolRefused(_)),
        "{err:?}"
    );
    assert_eq!(engine.mempool().len(), 2);
    // The refused one was not remembered, so it can be sent again later.
    assert!(!engine.has_tx(&transfer_of(3, 0).hash()));
}

#[test]
fn a_full_pool_makes_room_for_a_higher_tip_by_dropping_the_lowest() {
    let mut engine = engine_with_limits(mempool::MempoolLimits {
        max_txs: 2,
        ..mempool::MempoolLimits::DEFAULT
    });
    // Tips cannot be set under the version the dev chain starts at, so the
    // eviction rule is exercised on the pool directly (it never looks at the
    // signature).
    let with_tip = |value, tip| {
        let mut tx = transfer_of(value, 0);
        tx.tx.tip = tip;
        tx
    };
    engine.mempool.push(with_tip(1, 5));
    engine.mempool.push(with_tip(2, 1));
    engine.make_room_for(&with_tip(3, 9)).unwrap();
    let tips: Vec<_> = engine.mempool().iter().map(|t| t.tx.tip).collect();
    assert_eq!(tips, vec![5], "the lowest tip made way");
    // Equal to the lowest left is not enough.
    engine.mempool.push(with_tip(4, 5));
    assert!(engine.make_room_for(&with_tip(5, 5)).is_err());
}

#[test]
fn the_byte_limit_applies_too() {
    let mut engine = engine_with_limits(mempool::MempoolLimits {
        max_bytes: 1,
        ..mempool::MempoolLimits::DEFAULT
    });
    let err = engine.submit_transaction(transfer_of(1, 0)).unwrap_err();
    assert!(
        matches!(err, qubit_core::CoreError::MempoolRefused(_)),
        "{err:?}"
    );
}

#[test]
fn transactions_whose_nonce_has_passed_are_dropped_from_the_pool() {
    let (mut state, genesis) = dev_genesis();
    let mut engine = ConsensusEngine::with_dev_genesis(0, state.clone(), &genesis);
    engine.start_height(1);
    engine.submit_transaction(transfer_of(10, 0)).unwrap();
    engine.submit_transaction(transfer_of(20, 0)).unwrap();
    // One of the pair is included elsewhere; the other can never apply now.
    let sender = Address::from_public_key(&dev_keypair(0).public.0);
    state
        .apply_transaction(&transfer_of(10, 0), state.tx_context(1))
        .unwrap();
    engine.state = state;
    assert!(state_nonce(&engine, &sender) == 1);
    engine.prune_stale_mempool();
    assert!(engine.mempool().is_empty());
}

fn state_nonce(engine: &ConsensusEngine, who: &Address) -> u64 {
    engine.state.account(who).map_or(0, |a| a.nonce)
}

#[test]
fn the_seen_set_forgets_its_oldest_hashes_instead_of_growing_forever() {
    let mut seen = mempool::SeenHashes::default();
    for i in 0..(mempool::SEEN_HASHES_MAX as u32 + 10) {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&i.to_le_bytes());
        seen.insert(h);
    }
    assert_eq!(seen.len(), mempool::SEEN_HASHES_MAX);
    assert!(!seen.contains(&[0u8; 32]), "the oldest is gone");
    let mut newest = [0u8; 32];
    newest[..4].copy_from_slice(&(mempool::SEEN_HASHES_MAX as u32 + 9).to_le_bytes());
    assert!(seen.contains(&newest));
}

#[test]
fn queued_evidence_survives_building_a_proposal() {
    use qubit_core::VoteType;
    let (state, genesis) = dev_genesis();
    let mut engine = ConsensusEngine::with_dev_genesis(1, state, &genesis);
    engine.start_height(1);
    for (hash,) in [([1u8; 32],), ([2u8; 32],)] {
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: hash,
            validator: 2,
        };
        let signature = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &vote,
            &keys::validator_keypair(2),
        );
        engine.handle_message(ConsensusMessage::Vote(SignedVote { vote, signature }));
    }
    assert_eq!(
        engine.pending_evidence.len(),
        1,
        "the double vote should be queued"
    );

    let first = engine.build_proposal_block().unwrap();
    assert_eq!(first.evidence.len(), 1);
    // The proposal may lose its round; the evidence must still be queued.
    assert_eq!(engine.pending_evidence.len(), 1);
    let second = engine.build_proposal_block().unwrap();
    assert_eq!(second.evidence.len(), 1);
}

#[test]
fn catch_up_refuses_a_block_from_a_version_this_build_lacks() {
    use qubit_core::protocol::{ProtocolSchedule, SUPPORTED_PROTOCOL_VERSION};
    let (state, _) = dev_genesis();
    // A fully valid version 1 block; only the schedule says it is the wrong rules.
    let schedule =
        ProtocolSchedule::new(vec![(0, 1), (1, SUPPORTED_PROTOCOL_VERSION + 1)]).unwrap();
    // Built by a node on the default rules, but linked to the checking node's
    // own genesis so the only thing wrong with it is its version.
    let scheduled = state.clone().with_protocol_schedule(schedule);
    let node_genesis = qubit_core::genesis_block(&scheduled);
    let block = honest_finalized_block(&state, &node_genesis);
    let state = scheduled;
    let mut node = ConsensusEngine::with_dev_genesis(3, state, &node_genesis);

    assert!(node.catch_up_block(block).is_empty());
    assert_eq!(
        node.finalized_height(),
        0,
        "an unsupported height must not apply"
    );
}

#[test]
fn a_proposal_for_a_round_we_have_not_reached_is_handled_when_we_get_there() {
    let (state, genesis) = dev_genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();
    for e in engines.iter_mut() {
        e.start_height(1);
    }
    let proposer = ValidatorSet::dev_proposer(1, 1) as usize;
    let listener = (proposer + 1) % 4;

    // The proposer reaches round 1 first and proposes.
    let (broadcasts, _) = collect_all_events(engines[proposer].reset_to_round(1));
    let proposal = broadcasts
        .into_iter()
        .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
        .expect("the round 1 proposer proposes on entering the round");

    // It reaches a validator still in round 0, which is not yet allowed to move.
    assert_eq!(engines[listener].round(), 0);
    let early = engines[listener].handle_message(proposal);
    assert!(early.is_empty());
    assert_eq!(engines[listener].round(), 0);

    // Once that validator gets to round 1 it acts on the proposal at once.
    let (broadcasts, _) = collect_all_events(engines[listener].reset_to_round(1));
    assert!(
        broadcasts.iter().any(|m| matches!(
            m,
            ConsensusMessage::Vote(v) if v.vote.vote_type == VoteType::Prevote
                && v.vote.round == 1
                && v.vote.block_hash != [0u8; 32]
        )),
        "the early proposal should have been replayed into a block prevote"
    );
}

#[test]
fn skipping_ahead_follows_voting_power_not_head_count() {
    let (mut state, _) = dev_genesis();
    let unit = qubit_core::DEV_TESTNET_MIN_ACTIVE_STAKE;
    // Validator 0 holds 7 of 10 shares; the other three hold one each.
    state.set_validator_bonded_stake(0, 7 * unit).unwrap();
    for id in 1..4 {
        state.set_validator_bonded_stake(id, unit).unwrap();
    }
    let genesis = qubit_core::genesis_block(&state);
    let mut engine = ConsensusEngine::with_dev_genesis(1, state, &genesis);
    engine.start_height(1);

    // Two light validators are two thirds of the head count but a fifth of the weight.
    assert_eq!(engine.note_validator_ahead(2, 5), None);
    assert_eq!(engine.note_validator_ahead(3, 5), None);
    // The heavy validator alone is more than a third of the weight.
    assert_eq!(engine.note_validator_ahead(0, 4), Some(4));
}

#[test]
fn a_validator_with_no_voting_power_cannot_move_anyone() {
    let (mut state, _) = dev_genesis();
    let unit = qubit_core::DEV_TESTNET_MIN_ACTIVE_STAKE;
    state.set_validator_bonded_stake(0, 0).unwrap();
    for id in 1..4 {
        state.set_validator_bonded_stake(id, unit).unwrap();
    }
    let genesis = qubit_core::genesis_block(&state);
    let mut engine = ConsensusEngine::with_dev_genesis(1, state, &genesis);
    engine.start_height(1);
    assert_eq!(engine.note_validator_ahead(0, 9), None);
    assert_eq!(engine.note_validator_ahead(2, 9), None);
    assert_eq!(engine.note_validator_ahead(3, 9), Some(9));
}

/// Four validators run straight through the switch to the open validator set:
/// version 1 up to height 3, the handover in block 3, version 2 from block 4,
/// with the epoch boundaries at 5 and 10 recomputing the set along the way.
#[test]
fn a_network_runs_straight_through_the_switch_to_the_open_validator_set() {
    use qubit_core::protocol::ProtocolSchedule;
    use qubit_core::{genesis_block, StakingParams};

    let (state, _) = dev_genesis();
    let state = state
        .with_protocol_schedule(ProtocolSchedule::new(vec![(0, 1), (4, 2)]).unwrap())
        .with_staking_params(StakingParams {
            epoch_blocks: 5,
            fee: qubit_core::FeeParams::FREE,
            ..StakingParams::MAINLINE
        });
    let genesis = genesis_block(&state);
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();

    // Money moves in the staking era too.
    let sender = dev_keypair(0);
    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    let body = Transaction::transfer(sender.public.0, recipient, 100, 0);
    let signed = SignedTransaction {
        signature: sender
            .sign(&body.signing_bytes(&qubit_core::dev_chain_id()))
            .0,
        tx: body,
    };
    for e in engines.iter_mut() {
        e.submit_transaction(signed.clone()).unwrap();
    }

    consensus_until(
        &mut engines,
        true,
        6000,
        &mut |engines: &[ConsensusEngine]| engines.iter().all(|e| e.finalized_height() >= 14),
    );

    for (i, e) in engines.iter().enumerate() {
        assert!(e.finalized_height() >= 14, "validator {i} stalled");
        assert_eq!(e.state().protocol_version_at(14), 2);
        assert_eq!(e.state().registry().len(), 4);
        assert!(e
            .state()
            .active_set_at(14)
            .is_some_and(|s| s.members.len() == 4));
        assert!(
            e.state()
                .registry()
                .iter()
                .all(|(_, entry)| entry.bonded > 0 && !entry.banned),
            "nobody was punished on the way through"
        );
        assert_eq!(
            e.state().account(&recipient).map(|a| a.balance),
            Some(DEV_GENESIS_BALANCE + 100)
        );
    }
    // Everyone reached the same registry and sets.
    let first = &engines[0];
    for e in &engines[1..] {
        assert_eq!(e.state().registry(), first.state().registry());
        assert_eq!(e.state().active_sets(), first.state().active_sets());
    }
}

/// A node that was never a genesis validator bonds, waits for the next epoch
/// to pick it up, and from then on votes with the rest. Until then it follows
/// the chain: it must not vote or propose without a seat.
#[test]
fn a_node_outside_genesis_joins_the_active_set_and_votes() {
    use qubit_core::account::Account;
    use qubit_core::protocol::ProtocolSchedule;
    use qubit_core::transaction::TxBody;
    use qubit_core::validator::DEV_TESTNET_BOND_AMOUNT;
    use qubit_core::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
    use qubit_core::{genesis_block, StakingParams, ValidatorSetKeys};

    let joiner_keys = dev_validator_keypair(4);
    let joiner_account = Address::from_public_key(&joiner_keys.public.0);

    let (mut state, _) = dev_genesis();
    state = state
        .with_protocol_schedule(ProtocolSchedule::new(vec![(0, 2)]).unwrap())
        .with_staking_params(StakingParams {
            epoch_blocks: 5,
            fee: qubit_core::FeeParams::FREE,
            ..StakingParams::MAINLINE
        });
    state.insert_account(joiner_account, Account::new(DEV_TESTNET_BOND_AMOUNT));
    let genesis = genesis_block(&state);

    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();
    engines.push(
        ConsensusEngine::with_genesis(
            0,
            state.clone(),
            &genesis,
            joiner_keys.clone(),
            ValidatorSetKeys::dev_derived(),
        )
        .as_outsider(),
    );
    assert!(engines[4].is_outsider() && !engines[4].is_member());

    let body = Transaction {
        fee_cap: 0,
        tip: 0,
        sender: joiner_keys.public.0,
        nonce: 0,
        body: TxBody::Bond {
            kem_key: dev_validator_kem_keypair(4).public.0,
            amount: DEV_TESTNET_BOND_AMOUNT,
        },
    };
    let bond = SignedTransaction {
        signature: joiner_keys.sign(&body.signing_bytes(state.chain_id())).0,
        tx: body,
    };
    for e in engines.iter_mut() {
        e.submit_transaction(bond.clone()).unwrap();
    }

    // Until the next epoch picks the joiner up, the four carry the chain alone.
    // After that, watch whose signatures the commits carry.
    let mut signers = std::collections::BTreeSet::new();
    consensus_until(
        &mut engines,
        true,
        9000,
        &mut |engines: &[ConsensusEngine]| {
            if engines[0].finalized_height() >= 20 {
                signers.extend(engines[0].last_commit.iter().map(|v| v.vote.validator));
            }
            engines.iter().all(|e| e.finalized_height() >= 40)
        },
    );

    for (i, e) in engines.iter().enumerate() {
        assert!(e.finalized_height() >= 40, "engine {i} stalled");
        assert_eq!(e.state().registry().len(), 5, "engine {i}");
        let latest = e.state().active_sets().last().unwrap();
        assert_eq!(latest.members.len(), 5, "engine {i} set");
    }
    let joiner = &engines[4];
    assert!(joiner.is_member(), "the joiner holds a seat now");
    assert_ne!(joiner.validator_id(), NO_SEAT);
    assert!(
        signers.contains(&joiner.validator_id()),
        "the joiner's vote shows up in commits: {signers:?}"
    );
}

/// Fees run through real blocks: a crowded block lifts the base fee, empty
/// ones bring it back to the flat minimum, every node agrees on it, and the
/// coins paid as base fee are gone from the supply while tips are not.
#[test]
fn the_base_fee_follows_how_full_blocks_are_and_the_burn_leaves_the_supply() {
    use qubit_core::protocol::ProtocolSchedule;
    use qubit_core::{genesis_block, FeeParams, StakingParams};

    const FLOOR: u128 = 50;
    const TIP: u128 = 7;
    const SENDS: u64 = 5;

    let (state, _) = dev_genesis();
    let state = state
        .with_protocol_schedule(ProtocolSchedule::new(vec![(0, 2)]).unwrap())
        .with_staking_params(StakingParams {
            fee: FeeParams {
                min_base_fee: FLOOR,
                change_denominator: 8,
                // One transaction fills a block as far as the fee is concerned.
                target_txs: 1,
            },
            ..StakingParams::MAINLINE
        });
    let genesis = genesis_block(&state);
    let supply_before = state.total_supply().unwrap();
    let mut engines: Vec<_> = (0..4)
        .map(|v| ConsensusEngine::with_dev_genesis(v, state.clone(), &genesis))
        .collect();
    assert_eq!(engines[0].state().base_fee(), FLOOR);

    // The pool takes one transaction per account at a time, so five accounts
    // each send once, to a sixth that sends nothing.
    let recipient = Address::from_public_key(&dev_keypair(7).public.0);
    for from in 0..SENDS as u8 {
        let sender = dev_keypair(from);
        let mut body = Transaction::transfer(sender.public.0, recipient, 100, 0);
        body.fee_cap = 10_000;
        body.tip = TIP;
        let signed = SignedTransaction {
            signature: sender
                .sign(&body.signing_bytes(&qubit_core::dev_chain_id()))
                .0,
            tx: body,
        };
        for e in engines.iter_mut() {
            e.submit_transaction(signed.clone()).unwrap();
        }
    }

    let mut highest = FLOOR;
    consensus_until(
        &mut engines,
        true,
        9000,
        &mut |engines: &[ConsensusEngine]| {
            highest = highest.max(engines[0].state().base_fee());
            engines.iter().all(|e| e.finalized_height() >= 30)
        },
    );

    for (i, e) in engines.iter().enumerate() {
        assert!(e.finalized_height() >= 30, "engine {i} stalled");
        assert_eq!(
            e.state().account(&recipient).map(|a| a.balance),
            Some(DEV_GENESIS_BALANCE + 100 * u128::from(SENDS)),
            "engine {i}: every transfer landed"
        );
        assert_eq!(e.state().base_fee(), FLOOR, "engine {i}: back on the floor");
    }
    assert!(highest > FLOOR, "a crowded block must lift the fee");
    // Every node holds the same state, base fee included.
    for e in &engines[1..] {
        assert_eq!(e.state().state_root(), engines[0].state().state_root());
    }
    // At least the floor was burned for each transfer, and tips stayed in the
    // system: the supply fell by the base fees alone.
    let burned = supply_before - engines[0].state().total_supply().unwrap();
    assert!(burned >= FLOOR * u128::from(SENDS), "burned {burned}");
    let tips_paid: u128 = engines[0]
        .state()
        .active_sets()
        .last()
        .unwrap()
        .members
        .iter()
        .map(|m| {
            engines[0]
                .state()
                .account(&Address::from_public_key(&m.key))
                .map_or(0, |a| a.balance)
        })
        .sum();
    assert!(
        tips_paid >= TIP * u128::from(SENDS),
        "proposers were paid the tips: {tips_paid}"
    );
}
