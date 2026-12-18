//! Signing journal: the rule that a validator signs at most one value for each
//! `(height, round, vote type)`, even across restarts and re-entered rounds.
//!
//! WHY this is its own module: the rule is a safety property of the whole
//! protocol, not of any one caller. Timeouts, late proposals, the halt/resume
//! path and node restarts all end up asking the engine to vote, and each used
//! to carry its own partial guard. Every one of them now passes through
//! [`ConsensusEngine::commit_to_vote`], so there is exactly one place where
//! "have I already answered this?" is decided.
//!
//! Persistence stays out of the engine (see the crate docs): the node supplies
//! a [`VoteJournal`] and the engine refuses to sign when the journal refuses.

use super::*;
use qubit_core::{ProposalRecord, VoteRecord, VoteSlot};

/// Durable storage for signing decisions, implemented by the node.
pub trait VoteJournal: Send {
    /// Make `record` survive a crash before returning `Ok`. The vote is only
    /// signed and sent after this succeeds.
    fn record(&mut self, record: &VoteRecord) -> Result<(), String>;

    /// Same for the block a proposer is about to sign a proposal for.
    fn record_proposal(&mut self, record: &ProposalRecord) -> Result<(), String>;
}

impl ConsensusEngine {
    /// Attach the durable journal. Without one the engine still enforces the
    /// rule for the life of the process, which is what in-process tests use.
    pub fn set_vote_journal(&mut self, journal: Box<dyn VoteJournal>) {
        self.vote_journal = Some(journal);
    }

    /// Reload decisions saved before a restart. Records for heights that are
    /// already final are ignored; they can no longer matter.
    pub fn restore_vote_records(&mut self, records: impl IntoIterator<Item = VoteRecord>) {
        for record in records {
            if record.slot.height > self.finalized_height {
                self.vote_slots.insert(record.slot, record.block_hash);
            }
        }
        self.restore_lock_from_journal(self.finalized_height + 1);
    }

    /// Reload proposals signed before a restart.
    pub fn restore_proposal_records(&mut self, records: impl IntoIterator<Item = ProposalRecord>) {
        for record in records {
            if record.height > self.finalized_height {
                self.proposal_slots
                    .insert((record.height, record.round), record.block_hash);
            }
        }
    }

    /// Whether this node may sign anything at the current height. One place
    /// for the rule that a validator without a seat, or one that does not
    /// implement the rules in force at this height, stays silent: a signature
    /// made under rules it does not understand could be one it must not give.
    pub(crate) fn may_sign(&self) -> bool {
        self.is_member && self.state.supports_height(self.height)
    }

    /// The proposal counterpart of [`Self::commit_to_vote`]: at most one block
    /// is ever signed for a `(height, round)`. Returns `false` when the
    /// proposal must not be signed, either because a different block was
    /// already signed for this round (a restarted proposer that rebuilt its
    /// block differently must stay silent, and timeouts move the round on) or
    /// because it could not be saved.
    pub(crate) fn commit_to_proposal(&mut self, block_hash: [u8; 32]) -> bool {
        if !self.may_sign() {
            return false;
        }
        let key = (self.height, self.round);
        if let Some(existing) = self.proposal_slots.get(&key) {
            return *existing == block_hash;
        }
        let record = ProposalRecord {
            height: self.height,
            round: self.round,
            block_hash,
        };
        if let Some(journal) = self.vote_journal.as_mut() {
            if let Err(error) = journal.record_proposal(&record) {
                tracing::error!(
                    height = self.height,
                    round = self.round,
                    %error,
                    "PROPOSAL JOURNAL ERROR: refusing to sign because the proposal could not be saved"
                );
                return false;
            }
        }
        self.proposal_slots.insert(key, block_hash);
        true
    }

    /// Rebuild the lock for `height` from the signing decisions we hold.
    ///
    /// The lock is whatever block we last precommitted at that height. It is
    /// called both on restart and every time a new height starts, because a
    /// node can be killed after voting at H+1 while the block at H was still
    /// unsaved: it then restarts, re-syncs H, and only afterwards reaches H+1.
    /// Without this the precommit it signed there would no longer bind it.
    pub(crate) fn restore_lock_from_journal(&mut self, height: u64) {
        let lock = self
            .vote_slots
            .iter()
            .filter(|(slot, hash)| {
                slot.height == height
                    && slot.vote_type == VoteType::Precommit
                    && **hash != [0u8; 32]
            })
            .max_by_key(|(slot, _)| slot.round)
            .map(|(slot, hash)| (slot.round, *hash));
        if let Some((round, hash)) = lock {
            self.locked_round = Some(round);
            self.locked_block_hash = Some(hash);
        }
    }

    /// Decide what to sign for the current slot.
    ///
    /// Returns the value already signed for this slot if there is one,
    /// otherwise journals `wanted` and returns it. `None` means the journal
    /// failed and the engine must not sign: staying silent is safe, signing
    /// something it could later contradict is not.
    pub(crate) fn commit_to_vote(
        &mut self,
        vote_type: VoteType,
        wanted: [u8; 32],
    ) -> Option<[u8; 32]> {
        if !self.may_sign() {
            return None;
        }
        let slot = VoteSlot {
            height: self.height,
            round: self.round,
            vote_type,
        };
        if let Some(existing) = self.vote_slots.get(&slot) {
            return Some(*existing);
        }
        let record = VoteRecord {
            slot,
            block_hash: wanted,
        };
        if let Some(journal) = self.vote_journal.as_mut() {
            if let Err(error) = journal.record(&record) {
                tracing::error!(
                    height = slot.height,
                    round = slot.round,
                    %error,
                    "VOTE JOURNAL ERROR: refusing to sign because the vote could not be saved"
                );
                return None;
            }
        }
        self.vote_slots.insert(slot, wanted);
        Some(wanted)
    }

    /// Forget decisions for heights that are final.
    pub(crate) fn prune_vote_slots(&mut self) {
        let finalized = self.finalized_height;
        self.vote_slots.retain(|slot, _| slot.height > finalized);
        self.proposal_slots
            .retain(|(height, _), _| *height > finalized);
    }
}
