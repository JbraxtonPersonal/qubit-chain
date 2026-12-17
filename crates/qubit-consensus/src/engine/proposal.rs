//! Inbound message routing, proposal validation, and prevote/precommit casting.

use super::*;

impl ConsensusEngine {
    pub fn handle_message(&mut self, msg: ConsensusMessage) -> Vec<ConsensusEvent> {
        self.refresh_halt_state();
        if self.halted_insufficient_validators {
            return Vec::new();
        }
        match msg {
            ConsensusMessage::Proposal(proposal) => self.handle_proposal(proposal),
            ConsensusMessage::Vote(vote) => self.handle_vote(vote),
        }
    }

    pub(crate) fn handle_proposal(&mut self, proposal: SignedProposal) -> Vec<ConsensusEvent> {
        if proposal.height != self.height {
            return Vec::new();
        }
        if proposal.round < self.round {
            return Vec::new();
        }
        // Authenticate before anything changes (see `handle_vote`).
        if ValidatorSet::proposer_among(
            self.state.validator_count(),
            proposal.height,
            proposal.round,
        ) != proposal.proposer
        {
            return Vec::new();
        }
        if !self.is_participating(proposal.proposer) {
            return Vec::new();
        }
        if !proposal.verify(self.state.chain_id(), &self.validator_set) {
            return Vec::new();
        }
        if proposal.round > self.round {
            if !self.round_is_reachable(proposal.round) {
                return Vec::new();
            }
            self.buffer_future_proposal(&proposal);
            let Some(target) = self.note_validator_ahead(proposal.proposer, proposal.round) else {
                return Vec::new();
            };
            let mut events = self.enter_round(target);
            events.extend(self.handle_proposal(proposal));
            return events;
        }
        if proposal.block.header.prev_hash != self.last_finalized_hash {
            return Vec::new();
        }
        if proposal.block.evidence.len() > MAX_EVIDENCE_PER_BLOCK {
            return Vec::new();
        }
        for evidence in &proposal.block.evidence {
            if evidence
                .verify(self.state.chain_id(), &self.validator_set)
                .is_err()
            {
                return Vec::new();
            }
        }
        let expected_root = self
            .state
            .preview_state_root_after_proposal(&proposal.block)
            .ok();
        if expected_root != Some(proposal.block.header.state_root) {
            return Vec::new();
        }

        if self.locked_block_hash == Some(proposal.block.proposal_hash()) {
            // Seeing the locked block again (e.g. after a restart) lets us
            // re-propose it when our turn comes.
            self.locked_block = Some(proposal.block.clone());
        }
        self.proposal = Some(proposal.block);
        if self.step == ConsensusStep::Propose {
            self.step = ConsensusStep::Prevote;
            return self.cast_prevote();
        }
        if self.step == ConsensusStep::Prevote {
            let my_vote = self.prevotes.get(&self.validator).map(|v| v.block_hash);
            // Safety invariant: once this validator has prevoted at a given
            // height/round (nil or block), it must never sign a second,
            // different prevote in that same height/round. A late proposal is
            // therefore ignored for THIS round; progress comes from normal
            // round advance.
            if my_vote.is_none() {
                return self.cast_prevote();
            }
        }
        if self.step == ConsensusStep::Precommit {
            let hash = self
                .proposal
                .as_ref()
                .map(|b| b.proposal_hash())
                .unwrap_or([0u8; 32]);
            let my_pc = self.precommits.get(&self.validator).map(|v| v.block_hash);
            // Safety invariant: once this validator has precommitted at a given
            // height/round (nil or block), it must never sign a second, different
            // precommit in that same height/round. A late proposal is therefore
            // ignored for THIS round; progress comes from normal round advance.
            if my_pc.is_none() {
                // Only a prevote quorum justifies precommitting this block; a
                // proposal arriving late is not one. Otherwise wait for the
                // timeout, which precommits nil.
                let _ = hash;
                return self.ensure_own_precommit(false);
            }
            return self.try_commit();
        }
        Vec::new()
    }

    pub(crate) fn cast_prevote(&mut self) -> Vec<ConsensusEvent> {
        // Safety invariant: one signed prevote per height/round, enforced at the
        // signing boundary so every caller (timeouts, proposals, round entry)
        // shares the same rule.
        if self.signed_prevotes.contains_key(&self.validator) {
            return Vec::new();
        }
        self.round_waiting_ticks = 0;
        let proposed = self
            .proposal
            .as_ref()
            .map(|b| b.proposal_hash())
            .unwrap_or([0u8; 32]);
        // Locking: once we precommitted a block at this height we only prevote
        // that block, and prevote nil for anything else. A different block can
        // still win this round without our prevote (3 others are enough at
        // n=4); we unlock by precommitting it when we see its prevote quorum.
        // Dropping this rule is what lets two different blocks each gather a
        // precommit quorum across rounds.
        let wanted = match self.locked_block_hash {
            Some(locked) if proposed != locked => [0u8; 32],
            _ => proposed,
        };
        // An earlier decision for this slot wins over what we would pick now.
        let Some(block_hash) = self.commit_to_vote(VoteType::Prevote, wanted) else {
            return Vec::new();
        };
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: self.height,
            round: self.round,
            block_hash,
            validator: self.validator,
        };
        let signed = self.sign_vote(&vote);
        self.record_prevote(signed.clone());
        let mut events = vec![ConsensusEvent::Broadcast(ConsensusMessage::Vote(signed))];
        events.extend(self.try_precommit());
        events
    }

    pub(crate) fn cast_precommit(&mut self, block_hash: [u8; 32]) -> Vec<ConsensusEvent> {
        if self.signed_precommits.contains_key(&self.validator) {
            return Vec::new();
        }
        self.round_waiting_ticks = 0;
        let Some(block_hash) = self.commit_to_vote(VoteType::Precommit, block_hash) else {
            return Vec::new();
        };
        if block_hash != [0u8; 32] {
            // Precommitting a block is what locks us on it.
            self.locked_round = Some(self.round);
            self.locked_block_hash = Some(block_hash);
            self.locked_block = self
                .proposal
                .clone()
                .filter(|b| b.proposal_hash() == block_hash);
        }
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height: self.height,
            round: self.round,
            block_hash,
            validator: self.validator,
        };
        let signed = self.sign_vote(&vote);
        self.record_precommit(signed.clone());
        let mut events = vec![ConsensusEvent::Broadcast(ConsensusMessage::Vote(signed))];
        events.extend(self.try_commit());
        events
    }

    pub(crate) fn sign_vote(&self, vote: &Vote) -> SignedVote {
        SignedVote {
            vote: vote.clone(),
            signature: signing::sign_vote(self.state.chain_id(), vote, &self.signing_key),
        }
    }
}
