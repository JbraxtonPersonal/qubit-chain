//! Round and height transitions, proposal signing, and message rebroadcast.

use super::*;
use std::collections::BTreeMap;

/// See [`ConsensusEngine::round_is_reachable`].
pub(crate) const MAX_ROUND_LOOKAHEAD: u32 = 64;

/// How many rounds past our own a message may be and still be kept for later.
/// Honest validators are at most a round or two apart; the bound keeps what a
/// faulty one can make us hold to a few thousand signed messages.
pub(crate) const MAX_BUFFERED_ROUNDS_AHEAD: u32 = 8;

/// Messages for rounds we have not reached, by round.
#[derive(Default)]
pub(crate) struct FutureMessages {
    /// At most one per round, since each round has one valid proposer.
    proposals: BTreeMap<u32, SignedProposal>,
    /// Per round, per validator and vote type: up to two distinct votes, so
    /// that a validator signing two different votes still yields evidence once
    /// both are replayed.
    votes: BTreeMap<u32, HashMap<(ValidatorId, VoteType), Vec<SignedVote>>>,
}

impl FutureMessages {
    pub(crate) fn clear(&mut self) {
        self.proposals.clear();
        self.votes.clear();
    }

    fn add_proposal(&mut self, proposal: SignedProposal) {
        self.proposals.entry(proposal.round).or_insert(proposal);
    }

    fn add_vote(&mut self, signed: SignedVote) {
        let slot = self
            .votes
            .entry(signed.vote.round)
            .or_default()
            .entry((signed.vote.validator, signed.vote.vote_type))
            .or_default();
        if slot.len() < 2
            && !slot
                .iter()
                .any(|v| v.vote.block_hash == signed.vote.block_hash)
        {
            slot.push(signed);
        }
    }

    /// Everything buffered for `round`, forgetting it and all earlier rounds.
    fn take_round(&mut self, round: u32) -> (Option<SignedProposal>, Vec<SignedVote>) {
        let proposal = self.proposals.remove(&round);
        self.proposals.retain(|r, _| *r > round);
        let votes = self
            .votes
            .remove(&round)
            .map(|m| m.into_values().flatten().collect())
            .unwrap_or_default();
        self.votes.retain(|r, _| *r > round);
        (proposal, votes)
    }
}

impl ConsensusEngine {
    pub fn start_height(&mut self, height: u64) -> Vec<ConsensusEvent> {
        if height != self.height {
            // A lock only means something within one height.
            self.locked_round = None;
            self.locked_block_hash = None;
            self.locked_block = None;
            self.valid_block_hash = None;
        }
        self.height = height;
        self.refresh_view();
        if self.locked_block_hash.is_none() {
            self.restore_lock_from_journal(height);
        }
        self.ahead.clear();
        self.future.clear();
        if !self.state.supports_height(height) {
            // The chain moved to rules this build does not have. Voting under
            // the old rules would fork off, so stay silent until upgraded.
            tracing::error!(
                height,
                version = self.state.protocol_version_at(height),
                "UPGRADE REQUIRED: protocol version not supported by this build; halting"
            );
            return Vec::new();
        }
        self.enter_round(0)
    }

    /// Jump to a given round at the live height.
    ///
    /// Test-only on purpose. The node used to call this with the highest round
    /// that peers reported over debug RPC, which let one peer's unsigned word
    /// move this validator to any round. Rounds now advance only through signed
    /// messages (the skip threshold) and timeouts.
    #[cfg(test)]
    pub fn sync_to_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        if round > self.round {
            self.enter_round(round)
        } else {
            Vec::new()
        }
    }

    /// Reset live round to match peers (clears votes; used when validators desync).
    pub fn reset_to_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        if round != self.round {
            self.enter_round(round)
        } else {
            Vec::new()
        }
    }

    /// Re-gossip the current round's signed messages (helps after slow peer connect).
    /// Does not rebuild proposals — changing the block hash mid-round desyncs votes.
    pub fn rebroadcast_pending(&self) -> Vec<ConsensusEvent> {
        // Without a seat there is nothing of ours to repeat: a message signed
        // for a seat we do not hold would carry someone else's number.
        if !self.is_member {
            return Vec::new();
        }
        let mut events = Vec::new();
        if !self.may_sign() {
            return events;
        }
        if let Some(block) = &self.proposal {
            // Only the round's proposer may send the proposal on, and only the
            // block it signed before: the journal refuses any other.
            if self.proposer_now() == self.validator {
                let journaled = self.proposal_slots.get(&(self.height, self.round));
                if journaled == Some(&block.proposal_hash()) {
                    events.push(ConsensusEvent::Broadcast(ConsensusMessage::Proposal(
                        self.sign_proposal_bytes(block.clone()),
                    )));
                }
            }
        }
        // Repeat exactly what this validator decided to sign for the live
        // round, read from its own record of decisions, never from the votes
        // other validators sent: an echo of someone else's vote that happens
        // to carry our seat number must not make us sign it.
        for vote_type in [VoteType::Prevote, VoteType::Precommit] {
            let slot = qubit_core::VoteSlot {
                height: self.height,
                round: self.round,
                vote_type,
            };
            if let Some(&block_hash) = self.vote_slots.get(&slot) {
                let vote = Vote {
                    vote_type,
                    height: self.height,
                    round: self.round,
                    block_hash,
                    validator: self.validator,
                };
                events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(
                    self.sign_vote(&vote),
                )));
            }
        }
        events
    }

    /// How far ahead of our own round an authenticated message may pull us.
    /// A legitimate peer is at most a few rounds ahead; an unbounded jump lets a
    /// single faulty validator burn rounds or overflow the counter.
    pub(crate) fn round_is_reachable(&self, round: u32) -> bool {
        round <= self.round.saturating_add(MAX_ROUND_LOOKAHEAD)
    }

    /// Remember that `validator` is at `round`, which is ahead of us. Returns
    /// the round to move to once validators holding more than a third of the
    /// voting power are ahead: the highest round that much weight has reached,
    /// so some honest validator is already there. Weight, not head count,
    /// because a few heavy validators matter more than many light ones, and a
    /// validator with no voting power never moves anyone.
    pub(crate) fn note_validator_ahead(
        &mut self,
        validator: ValidatorId,
        round: u32,
    ) -> Option<u32> {
        let seen = self.ahead.entry(validator).or_insert(round);
        *seen = (*seen).max(round);
        let mut ahead: Vec<(u32, Amount)> = self
            .ahead
            .iter()
            .filter(|(_, r)| **r > self.round)
            .map(|(v, r)| (*r, self.view.power(*v)))
            .collect();
        // Walk from the highest round down, adding weight until it is enough.
        ahead.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let needed = self.view.skip_power();
        let mut weight: Amount = 0;
        for (round, power) in ahead {
            weight = weight.saturating_add(power);
            if weight >= needed {
                return Some(round);
            }
        }
        None
    }

    /// Remember an authenticated proposal for a round we have not reached.
    pub(crate) fn buffer_future_proposal(&mut self, proposal: &SignedProposal) {
        if proposal.round <= self.round.saturating_add(MAX_BUFFERED_ROUNDS_AHEAD) {
            self.future.add_proposal(proposal.clone());
        }
    }

    /// Remember an authenticated vote for a round we have not reached.
    pub(crate) fn buffer_future_vote(&mut self, signed: &SignedVote) {
        if signed.vote.round <= self.round.saturating_add(MAX_BUFFERED_ROUNDS_AHEAD) {
            self.future.add_vote(signed.clone());
        }
    }

    pub(crate) fn enter_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        let mut events = self.enter_round_fresh(round);
        // Handle what peers sent for this round before we got here. The round
        // may have moved again while handling (a skip), which is fine: the
        // messages are replayed against the round they belong to.
        let entered = self.round;
        let (proposal, votes) = self.future.take_round(entered);
        if let Some(proposal) = proposal {
            events.extend(self.handle_proposal(proposal));
        }
        for vote in votes {
            events.extend(self.handle_vote(vote));
        }
        events
    }

    fn enter_round_fresh(&mut self, round: u32) -> Vec<ConsensusEvent> {
        self.round = round;
        self.ahead.retain(|_, r| *r > round);
        self.step = ConsensusStep::Propose;
        self.proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.signed_prevotes.clear();
        self.signed_precommits.clear();
        self.round_waiting_ticks = 0;

        let proposer = self.proposer_now();
        if !self.is_participating(proposer) {
            if let Some(next) = self.round.checked_add(1) {
                return self.enter_round_fresh(next);
            }
        }

        let mut events = vec![ConsensusEvent::EnterRound {
            height: self.height,
            round: self.round,
        }];

        // The first round of a height waits out the block interval before the
        // proposer speaks (`periodic_tick` releases it). Later rounds have
        // already waited through a timeout, so they propose at once.
        if self.is_member && proposer == self.validator && !self.waits_for_block_interval() {
            events.extend(self.propose_now());
        }

        events
    }

    /// Whether this round's proposer holds back until the block interval has
    /// passed. Only the first round of a height does.
    pub(crate) fn waits_for_block_interval(&self) -> bool {
        self.round == 0 && self.min_block_ticks > 0
    }

    /// Build, journal, sign and broadcast this node's proposal for the round.
    pub(crate) fn propose_now(&mut self) -> Vec<ConsensusEvent> {
        let mut events = Vec::new();
        if let Some(block) = self.build_proposal_block() {
            // Journaled before signing; if this round already has a
            // different signed proposal (we restarted and rebuilt the
            // block differently), stay silent and let the round time out.
            if let Some(signed) = self.sign_proposal(block.clone()) {
                self.proposal = Some(block);
                self.step = ConsensusStep::Prevote;
                events.push(ConsensusEvent::Broadcast(ConsensusMessage::Proposal(
                    signed,
                )));
                events.extend(self.cast_prevote());
            }
        }
        events
    }

    /// Set how long a height's first proposer waits before proposing, in
    /// engine ticks (about two seconds each). This is what makes the chain
    /// produce blocks at a steady pace instead of as fast as votes can travel.
    /// The wait is counted from entering the round, so the real gap is between
    /// `ticks - 1` and `ticks` tick lengths. Other validators wait for the
    /// proposal this long on top of the usual grace period, so a slow proposer
    /// does not cause a nil round. It is honest pacing, not a rule others
    /// check: a proposer that ignores it is not rejected.
    pub fn set_min_block_ticks(&mut self, ticks: u32) {
        self.min_block_ticks = ticks;
    }

    pub(crate) fn sign_proposal(&mut self, block: Block) -> Option<SignedProposal> {
        if !self.commit_to_proposal(block.proposal_hash()) {
            return None;
        }
        Some(self.sign_proposal_bytes(block))
    }

    /// Signs without consulting the journal. Only for repeating a proposal the
    /// journal already holds.
    pub(super) fn sign_proposal_bytes(&self, block: Block) -> SignedProposal {
        let proposer = self.validator;
        let signature = signing::sign_proposal(
            self.state.chain_id(),
            self.height,
            self.round,
            proposer,
            &block.proposal_hash(),
            &self.signing_key,
        );
        SignedProposal {
            height: self.height,
            round: self.round,
            proposer,
            block,
            signature,
        }
    }
}
