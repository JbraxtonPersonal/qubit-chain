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
        if ValidatorSet::proposer(proposal.height, proposal.round) != proposal.proposer {
            return Vec::new();
        }
        if !self.is_participating(proposal.proposer) {
            return Vec::new();
        }
        if !proposal.verify(&self.validator_set) {
            return Vec::new();
        }
        if proposal.round > self.round {
            if !self.round_is_reachable(proposal.round) {
                return Vec::new();
            }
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
            if evidence.verify(&self.validator_set).is_err() {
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
                return self.cast_precommit(hash);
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
        let wanted = self
            .proposal
            .as_ref()
            .map(|b| b.proposal_hash())
            .unwrap_or([0u8; 32]);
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
            signature: signing::sign_vote(vote, &self.signing_key),
        }
    }
}
