//! Vote intake, equivocation-evidence queuing, and quorum accounting.

use super::*;
use qubit_core::SigningKeys;

impl ConsensusEngine {
    /// A precommit for the block we just finalized that arrived after we already
    /// moved on. It still counts as proof the validator was present, so fold it
    /// into the commit our next proposal carries; otherwise a validator whose
    /// precommit merely lost the race to the first quorum would be counted
    /// absent and, over enough blocks, slashed for downtime.
    fn absorb_late_precommit(&mut self, signed: SignedVote) {
        let vote = &signed.vote;
        let Some(first) = self.last_commit.first() else {
            return;
        };
        // The vote belongs to the previous block, so it is read against that
        // block's validators. Usually they are this height's too; across an
        // epoch boundary they are a different set with different numbers, and
        // our own presence tracking (kept in the new numbers) says nothing
        // about them.
        let previous = self.state.view_at(self.finalized_height);
        let same_set = previous == self.view;
        let eligible = if same_set {
            self.view.contains(vote.validator) && self.is_participating(vote.validator)
        } else {
            previous.power(vote.validator) > 0
        };
        if vote.vote_type != VoteType::Precommit
            || vote.height != self.finalized_height
            || vote.block_hash != self.last_finalized_hash
            || vote.round != first.vote.round
            || self
                .last_commit
                .iter()
                .any(|s| s.vote.validator == vote.validator)
            || !eligible
            || !signing::verify_vote(self.state.chain_id(), &previous, vote, &signed.signature)
        {
            return;
        }
        self.last_commit.push(signed);
        self.last_commit.sort_by_key(|s| s.vote.validator);
    }

    pub(crate) fn handle_vote(&mut self, signed: SignedVote) -> Vec<ConsensusEvent> {
        if signed.vote.height + 1 == self.height {
            self.absorb_late_precommit(signed);
            return Vec::new();
        }
        if signed.vote.height != self.height {
            return Vec::new();
        }
        if signed.vote.round < self.round {
            return Vec::new();
        }
        // Authenticate before anything changes: a forged or ineligible message
        // must not be able to move the round or make us sign anything.
        if !self.view.contains(signed.vote.validator) {
            return Vec::new();
        }
        if !self.is_participating(signed.vote.validator) {
            return Vec::new();
        }
        if !signing::verify_vote(
            self.state.chain_id(),
            &self.view,
            &signed.vote,
            &signed.signature,
        ) {
            return Vec::new();
        }
        if signed.vote.round > self.round {
            if !self.round_is_reachable(signed.vote.round) {
                return Vec::new();
            }
            self.buffer_future_vote(&signed);
            let Some(target) = self.note_validator_ahead(signed.vote.validator, signed.vote.round)
            else {
                return Vec::new();
            };
            let mut events = self.enter_round(target);
            events.extend(self.handle_vote(signed));
            return events;
        }

        match signed.vote.vote_type {
            VoteType::Prevote => {
                self.record_prevote(signed);
                self.try_precommit()
            }
            VoteType::Precommit => {
                if self.step == ConsensusStep::Prevote {
                    self.step = ConsensusStep::Precommit;
                }
                self.record_precommit(signed);
                let mut events = self.try_commit();
                events.extend(self.ensure_own_precommit(false));
                events
            }
        }
    }

    /// Cast our precommit once there is a safe value for it.
    ///
    /// A block is precommitted only after we saw a prevote quorum for it in this
    /// round; our own prevote alone proves nothing, and precommitting on it is how
    /// a validator ends up locked on a block most others never agreed to.
    /// Without a quorum, `after_timeout` decides: before the prevote timeout we
    /// wait, afterwards we precommit nil.
    pub(crate) fn ensure_own_precommit(&mut self, after_timeout: bool) -> Vec<ConsensusEvent> {
        if self.precommits.contains_key(&self.validator) {
            return Vec::new();
        }
        let quorum = self.effective_quorum();
        let nil = [0u8; 32];

        if self.nil_prevote_quorum() >= quorum {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit(nil);
        }

        if let Some(block) = &self.proposal {
            let hash = block.proposal_hash();
            if self.prevote_quorum_for(hash) >= quorum {
                self.step = ConsensusStep::Precommit;
                return self.cast_precommit(hash);
            }
        }

        if after_timeout {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit(nil);
        }
        Vec::new()
    }

    pub(crate) fn queue_equivocation_evidence(&mut self, vote_a: SignedVote, vote_b: SignedVote) {
        // The seat is only a number; the key is what the evidence is about.
        let Some(signer) = self.view.signing_key(vote_a.vote.validator) else {
            return;
        };
        let evidence = EquivocationEvidence {
            signer: signer.0,
            vote_a,
            vote_b,
        };
        if self.state.check_evidence(&evidence, self.height).is_err() {
            return;
        }
        tracing::warn!(
            validator = evidence.vote_a.vote.validator,
            vote_type = ?evidence.vote_a.vote.vote_type,
            height = evidence.vote_a.vote.height,
            round = evidence.vote_a.vote.round,
            hash_a = ?evidence.vote_a.vote.block_hash,
            hash_b = ?evidence.vote_b.vote.block_hash,
            local_validator = self.validator,
            is_local = evidence.vote_a.vote.validator == self.validator,
            "equivocation evidence queued from conflicting signed votes"
        );
        let hash = evidence.evidence_hash();
        if !self.pending_evidence_hashes.insert(hash) {
            return;
        }
        self.pending_evidence.push(evidence);
    }

    pub(crate) fn record_prevote(&mut self, signed: SignedVote) {
        let vote = signed.vote.clone();
        if !self.is_participating(vote.validator) {
            return;
        }

        if let Some(existing) = self.signed_prevotes.get(&vote.validator) {
            if existing.vote.height == vote.height
                && existing.vote.round == vote.round
                && existing.vote.block_hash != vote.block_hash
            {
                let vid = vote.validator;
                self.queue_equivocation_evidence(existing.clone(), signed);
                self.prevotes.remove(&vid);
                self.signed_prevotes.remove(&vid);
                self.precommits.remove(&vid);
                self.signed_precommits.remove(&vid);
                self.refresh_halt_state();
                return;
            }
        }

        self.prevotes.insert(vote.validator, vote);
        self.signed_prevotes.insert(signed.vote.validator, signed);
    }

    pub(crate) fn record_precommit(&mut self, signed: SignedVote) {
        let vote = signed.vote.clone();
        if !self.is_participating(vote.validator) {
            return;
        }

        if let Some(existing) = self.signed_precommits.get(&vote.validator) {
            if existing.vote.height == vote.height
                && existing.vote.round == vote.round
                && existing.vote.block_hash != vote.block_hash
            {
                let vid = vote.validator;
                self.queue_equivocation_evidence(existing.clone(), signed);
                self.prevotes.remove(&vid);
                self.signed_prevotes.remove(&vid);
                self.precommits.remove(&vid);
                self.signed_precommits.remove(&vid);
                self.refresh_halt_state();
                return;
            }
        }

        self.precommits.insert(vote.validator, vote);
        self.signed_precommits.insert(signed.vote.validator, signed);
    }

    /// Assemble the signed precommit certificate justifying finalization of
    /// `proposal_hash`, plus the matching participation bitmask. Iterates in
    /// validator-id order for deterministic byte output. Any validator holding a
    /// precommit quorum may call this; the result is valid proof of finality but
    /// not canonical, which is why block identity excludes it.
    pub(crate) fn build_commit_certificate(
        &self,
        proposal_hash: [u8; 32],
    ) -> (qubit_core::ValidatorBitmap, Vec<SignedVote>) {
        let mut mask = qubit_core::ValidatorBitmap::empty(self.view.len());
        let mut certificate = Vec::new();
        for vid in self.view.ids() {
            if let Some(signed) = self.signed_precommits.get(&vid) {
                if signed.vote.block_hash == proposal_hash && self.is_participating(vid) {
                    mask.set(vid as usize);
                    certificate.push(signed.clone());
                }
            }
        }
        (mask, certificate)
    }

    /// Number of participating validators that prevoted nil (display only).
    pub(crate) fn nil_prevote_count(&self) -> usize {
        self.prevotes
            .values()
            .filter(|v| v.block_hash == [0u8; 32] && self.is_participating(v.validator))
            .count()
    }

    /// Number of participating validators that prevoted `hash` (display only).
    pub(crate) fn prevote_count_for(&self, hash: [u8; 32]) -> usize {
        self.prevotes
            .values()
            .filter(|v| v.block_hash == hash && self.is_participating(v.validator))
            .count()
    }

    /// Voting power behind nil prevotes.
    pub(crate) fn nil_prevote_quorum(&self) -> Amount {
        self.prevote_quorum_for([0u8; 32])
    }

    /// Voting power behind prevotes for `hash`. Decisions use power, never a
    /// head count, so the rule stays right when validators carry different
    /// stakes.
    pub(crate) fn prevote_quorum_for(&self, hash: [u8; 32]) -> Amount {
        self.prevotes
            .values()
            .filter(|v| v.block_hash == hash && self.is_participating(v.validator))
            .map(|v| self.view.power(v.validator))
            .fold(0, Amount::saturating_add)
    }

    pub(crate) fn power_yet_to_vote_prevotes(&self) -> Amount {
        self.power_yet_to_vote(&self.prevotes)
    }

    pub(crate) fn power_yet_to_vote_precommits(&self) -> Amount {
        self.power_yet_to_vote(&self.precommits)
    }

    /// Power of participating validators that have not yet voted in `votes`.
    fn power_yet_to_vote<T>(&self, votes: &HashMap<ValidatorId, T>) -> Amount {
        self.state
            .validator_ids()
            .filter(|id| self.is_participating(*id) && !votes.contains_key(id))
            .map(|id| self.view.power(id))
            .fold(0, Amount::saturating_add)
    }

    /// True if +2/3 prevotes for `hash` are still achievable given current votes.
    pub(crate) fn block_prevote_can_still_reach_quorum(&self, hash: [u8; 32]) -> bool {
        let quorum = self.effective_quorum();
        let have = self.prevote_quorum_for(hash);
        if have >= quorum {
            return false;
        }
        have.saturating_add(self.power_yet_to_vote(&self.prevotes)) >= quorum
    }

    pub(crate) fn block_precommit_can_still_reach_quorum(&self, hash: [u8; 32]) -> bool {
        let quorum = self.effective_quorum();
        let have = self.precommit_quorum_for(hash);
        if have >= quorum {
            return false;
        }
        have.saturating_add(self.power_yet_to_vote(&self.precommits)) >= quorum
    }

    /// Number of participating validators that precommitted `hash` (display only).
    pub(crate) fn precommit_count_for(&self, hash: [u8; 32]) -> usize {
        self.precommits
            .values()
            .filter(|v| v.block_hash == hash && self.is_participating(v.validator))
            .count()
    }

    /// Voting power behind precommits for `hash`.
    pub(crate) fn precommit_quorum_for(&self, hash: [u8; 32]) -> Amount {
        self.precommits
            .values()
            .filter(|v| v.block_hash == hash && self.is_participating(v.validator))
            .map(|v| self.view.power(v.validator))
            .fold(0, Amount::saturating_add)
    }
}
