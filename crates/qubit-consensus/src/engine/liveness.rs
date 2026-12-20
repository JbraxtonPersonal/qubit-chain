//! Liveness: periodic ticking and step timeouts, plus the monitoring view of
//! which validators this node can currently reach.
//!
//! Reachability is local and differs from node to node (a validator can be
//! reachable through a relay and not by a direct connection), so it never
//! decides anything the protocol depends on: not which votes count, not the
//! quorum, not when a round or height starts. Those depend only on the agreed
//! state. Reachability is kept for operators and peer repair.

use super::*;

impl ConsensusEngine {
    /// Called periodically (~2s) from the node main loop.
    pub fn periodic_tick(&mut self) -> Vec<ConsensusEvent> {
        self.refresh_halt_state();

        if self.step == ConsensusStep::Propose && self.proposal.is_some() {
            self.step = ConsensusStep::Prevote;
        }

        self.round_waiting_ticks = self.round_waiting_ticks.saturating_add(1);

        if self.step == ConsensusStep::Propose
            && self.proposal.is_none()
            && self.is_member
            && self.proposer_now() == self.validator
            && self.waits_for_block_interval()
            && self.round_waiting_ticks >= self.min_block_ticks
        {
            // The block interval is up: speak now. Proposing resets nothing the
            // round timeout depends on, so the wait counts toward it.
            return self.propose_now();
        }

        if self.step == ConsensusStep::Propose && self.proposal.is_none() {
            let proposer = self.proposer_now();
            if !self.is_participating(proposer) {
                self.round_waiting_ticks = 0;
                self.step = ConsensusStep::Prevote;
                return self.cast_prevote();
            }
            if self.round_waiting_ticks >= self.propose_grace_ticks() {
                self.round_waiting_ticks = 0;
                self.step = ConsensusStep::Prevote;
                return self.cast_prevote();
            }
            return Vec::new();
        }

        if self.round_waiting_ticks < self.propose_grace_ticks() {
            return Vec::new();
        }

        self.round_waiting_ticks = 0;

        if self.step == ConsensusStep::Precommit && !self.precommits.contains_key(&self.validator) {
            let events = self.ensure_own_precommit(true);
            if !events.is_empty() {
                return events;
            }
        }

        match self.step {
            ConsensusStep::Prevote => self.timeout_prevote(),
            ConsensusStep::Precommit => self.timeout_precommit(),
            _ => Vec::new(),
        }
    }

    /// Abandon a block without +2/3 prevotes and move toward nil precommit.
    pub(crate) fn timeout_prevote(&mut self) -> Vec<ConsensusEvent> {
        let quorum = self.effective_quorum();
        let nil = [0u8; 32];

        // Only wait for more block prevotes when we hold the proposal and quorum is still reachable.
        if let Some(block) = &self.proposal {
            let hash = block.proposal_hash();
            if self.prevote_quorum_for(hash) >= quorum {
                return Vec::new();
            }
            if self.block_prevote_can_still_reach_quorum(hash) {
                return Vec::new();
            }
            self.proposal = None;
        }

        let my_prevote = self.prevotes.get(&self.validator).map(|v| v.block_hash);
        if my_prevote.is_none() {
            return self.cast_prevote();
        }

        if self.nil_prevote_quorum() >= quorum {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit(nil);
        }

        // The prevote step timed out with no quorum for anything: precommit nil.
        // This applies whatever we prevoted. Precommitting our own block prevote
        // here (as the old code did) is what could lock a validator onto a block
        // that most others never agreed to.
        self.log_prevote_stall_if_fully_voted(quorum);
        self.step = ConsensusStep::Precommit;
        self.ensure_own_precommit(true)
    }

    fn log_prevote_stall_if_fully_voted(&self, quorum: Amount) {
        let nil = [0u8; 32];
        if self.power_yet_to_vote_prevotes() > 0 {
            return;
        }
        let voted = self
            .prevotes
            .keys()
            .filter(|id| self.is_participating(**id))
            .count();
        let block_hashes: HashSet<_> = self
            .prevotes
            .values()
            .filter(|v| self.is_participating(v.validator) && v.block_hash != nil)
            .map(|v| v.block_hash)
            .collect();
        let top_block = block_hashes
            .iter()
            .map(|h| self.prevote_quorum_for(*h))
            .max()
            .unwrap_or(0);
        let nil_count = self.nil_prevote_quorum();
        if top_block >= quorum || nil_count >= quorum {
            return;
        }
        tracing::warn!(
            height = self.height,
            round = self.round,
            step = ?self.step,
            quorum,
            voted,
            nil_prevotes = nil_count,
            top_block_prevotes = top_block,
            has_proposal = self.proposal.is_some(),
            "consensus STALL: all validators prevoted but no precommit quorum path"
        );
    }

    /// Advance round when precommits cannot reach quorum (e.g. proposer died).
    pub(crate) fn timeout_precommit(&mut self) -> Vec<ConsensusEvent> {
        let quorum = self.effective_quorum();
        let nil = [0u8; 32];

        if let Some(block) = &self.proposal {
            let hash = block.proposal_hash();
            if self.precommit_quorum_for(hash) >= quorum {
                return Vec::new();
            }
            if self.block_precommit_can_still_reach_quorum(hash) {
                return Vec::new();
            }
        } else {
            for hash in self
                .precommits
                .values()
                .filter(|v| self.is_participating(v.validator))
                .map(|v| v.block_hash)
                .filter(|h| *h != nil)
                .collect::<HashSet<_>>()
            {
                if self.precommit_quorum_for(hash) >= quorum {
                    return Vec::new();
                }
                if self.block_precommit_can_still_reach_quorum(hash) {
                    return Vec::new();
                }
            }
        }

        if self.precommit_quorum_for(nil) >= quorum {
            // A round that ended in a nil quorum is always followed by another.
            // Capping the number of rounds would turn a long bad patch into a
            // permanent stop.
            return match self.round.checked_add(1) {
                Some(next) => self.enter_round(next),
                None => Vec::new(),
            };
        }

        if !self.precommits.contains_key(&self.validator) {
            return self.ensure_own_precommit(true);
        }

        if self.irreconcilable_precommit_split(quorum) {
            if let Some(next) = self.round.checked_add(1) {
                tracing::warn!(
                    height = self.height,
                    round = self.round,
                    next_round = next,
                    quorum,
                    "irreconcilable precommit split: advancing round"
                );
                return self.enter_round(next);
            }
            return Vec::new();
        }

        Vec::new()
    }

    /// All participating validators have precommitted but neither a block nor nil
    /// vote can reach quorum — the split that previously deadlocked the round.
    fn irreconcilable_precommit_split(&self, quorum: Amount) -> bool {
        let nil = [0u8; 32];
        if self.power_yet_to_vote_precommits() > 0 {
            return false;
        }
        let block_hashes: HashSet<_> = self
            .precommits
            .values()
            .filter(|v| self.is_participating(v.validator) && v.block_hash != nil)
            .map(|v| v.block_hash)
            .collect();
        let top_block = block_hashes
            .iter()
            .map(|h| self.precommit_quorum_for(*h))
            .max()
            .unwrap_or(0);
        let nil_count = self.precommit_quorum_for(nil);
        top_block < quorum && nil_count < quorum
    }

    /// Record that this node cannot currently reach a validator. This is for
    /// monitoring only: the validator's votes still count, the quorum does not
    /// change and no round starts. Whether a validator is really gone is
    /// decided by whether its votes arrive, not by this node's connections.
    pub fn mark_validator_absent(&mut self, id: ValidatorId) -> Vec<ConsensusEvent> {
        if !self.absent_validators.insert(id) {
            return Vec::new();
        }
        self.refresh_halt_state();
        tracing::info!(
            validator = id,
            reachable = self.reachable_count(),
            floor = self.min_active_floor(),
            "validator not reachable from this node"
        );
        Vec::new()
    }

    pub fn mark_validator_present(&mut self, id: ValidatorId) -> Vec<ConsensusEvent> {
        if self.absent_validators.remove(&id) {
            tracing::info!(
                validator = id,
                reachable = self.reachable_count(),
                floor = self.min_active_floor(),
                "validator reachable from this node again"
            );
        }
        self.refresh_halt_state();
        Vec::new()
    }

    /// How many validators this node can reach right now. A monitoring number.
    pub(crate) fn reachable_count(&self) -> usize {
        self.view
            .ids()
            .filter(|&id| self.is_participating(id) && !self.absent_validators.contains(&id))
            .count()
    }

    pub(crate) fn min_active_floor(&self) -> usize {
        min_active_validator_floor(self.view.len())
    }

    /// Whether this node can reach enough validators to expect progress. A
    /// status display only; it never gates a vote or a commit.
    pub(crate) fn has_min_active_validators(&self) -> bool {
        self.reachable_count() >= self.min_active_floor()
    }

    /// Voting power a vote must reach to count as a quorum: strictly more than
    /// two thirds of the total power in the agreed state. It depends on the
    /// state alone, never on which validators this node currently believes are
    /// reachable, so every node computes the same number.
    pub(crate) fn effective_quorum(&self) -> Amount {
        self.view.quorum_power()
    }

    /// The same threshold as a head count, for status displays only.
    pub(crate) fn effective_quorum_count(&self) -> usize {
        let n = self.reachable_count();
        if n == 0 {
            return 1;
        }
        ((2 * n) / 3 + 1).min(n)
    }

    /// Whether a validator has voting power in the current view. This is the
    /// only thing that decides whether its votes and proposals count.
    pub(crate) fn is_participating(&self, id: ValidatorId) -> bool {
        self.view.power(id) > 0
    }

    /// Update the monitoring flag that says this node cannot reach enough
    /// validators. Nothing in consensus reads it.
    pub(crate) fn refresh_halt_state(&mut self) {
        let active = self.reachable_count();
        let floor = self.min_active_floor();
        let should_halt = active < floor;
        if should_halt != self.halted_insufficient_validators {
            self.halted_insufficient_validators = should_halt;
            if should_halt {
                tracing::warn!(
                    active,
                    floor,
                    "REACHABILITY LOW: this node reaches fewer validators than the floor (monitoring only; consensus is unaffected)"
                );
            } else {
                tracing::info!(
                    active,
                    floor,
                    "REACHABILITY RESTORED: this node reaches the floor again"
                );
            }
        }
    }

    /// How long each step waits before giving up on the round.
    ///
    /// Grows with the round number (capped) so that, once the network settles,
    /// some round is long enough for its proposal and votes to arrive. A fixed
    /// timeout shorter than the real message delay makes every round fail
    /// forever, which is what strict locking would otherwise expose (gap D8).
    pub(crate) fn propose_grace_ticks(&self) -> u32 {
        let base = if self.mempool.is_empty() {
            PROPOSE_GRACE_TICKS
        } else {
            MEMPOOL_PROPOSE_GRACE_TICKS
        };
        // The first round also waits out the block interval, which the proposer
        // spends before it proposes.
        let interval = if self.waits_for_block_interval() {
            self.min_block_ticks
        } else {
            0
        };
        interval + base + self.round.min(ROUND_TIMEOUT_GROWTH_CAP) * ROUND_TIMEOUT_GROWTH_TICKS
    }
}
