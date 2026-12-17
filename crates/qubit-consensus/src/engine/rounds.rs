//! Round and height transitions, proposal signing, and message rebroadcast.

use super::*;

/// See [`ConsensusEngine::round_is_reachable`].
pub(crate) const MAX_ROUND_LOOKAHEAD: u32 = 64;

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
        if self.locked_block_hash.is_none() {
            self.restore_lock_from_journal(height);
        }
        self.ahead.clear();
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
        let mut events = Vec::new();
        if let Some(block) = &self.proposal {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Proposal(
                self.sign_proposal(block.clone()),
            )));
        }
        if let Some(vote) = self.prevotes.get(&self.validator) {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(
                SignedVote {
                    vote: vote.clone(),
                    signature: signing::sign_vote(self.state.chain_id(), vote, &self.signing_key),
                },
            )));
        }
        if let Some(vote) = self.precommits.get(&self.validator) {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(
                SignedVote {
                    vote: vote.clone(),
                    signature: signing::sign_vote(self.state.chain_id(), vote, &self.signing_key),
                },
            )));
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
    /// the round to move to once [`skip_threshold`] distinct validators are
    /// ahead: the highest round that many of them have reached, so at least one
    /// honest validator is already there.
    pub(crate) fn note_validator_ahead(
        &mut self,
        validator: ValidatorId,
        round: u32,
    ) -> Option<u32> {
        let seen = self.ahead.entry(validator).or_insert(round);
        *seen = (*seen).max(round);
        let mut rounds: Vec<u32> = self
            .ahead
            .values()
            .copied()
            .filter(|r| *r > self.round)
            .collect();
        let threshold = skip_threshold(self.state.validator_count());
        if rounds.len() < threshold {
            return None;
        }
        rounds.sort_unstable_by(|a, b| b.cmp(a));
        Some(rounds[threshold - 1])
    }

    pub(crate) fn enter_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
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
            let next = self.round.saturating_add(1);
            if next < self.state.validator_count() as u32 * 10 {
                return self.enter_round(next);
            }
        }

        let mut events = vec![ConsensusEvent::EnterRound {
            height: self.height,
            round: self.round,
        }];

        if proposer == self.validator {
            if let Some(block) = self.build_proposal_block() {
                let signed = self.sign_proposal(block.clone());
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

    pub(crate) fn sign_proposal(&self, block: Block) -> SignedProposal {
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
