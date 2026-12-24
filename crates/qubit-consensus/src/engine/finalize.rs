//! Precommit/commit transitions, finalization, and finalized-block application
//! from peers (gossip catch-up and explicit resync).

use super::*;

impl ConsensusEngine {
    pub(crate) fn try_precommit(&mut self) -> Vec<ConsensusEvent> {
        let quorum = self.effective_quorum();
        if self.step != ConsensusStep::Prevote {
            return Vec::new();
        }

        let proposal_hash = self.proposal.as_ref().map(|b| b.proposal_hash());
        if let Some(hash) = proposal_hash {
            if self.prevote_quorum_for(hash) >= quorum {
                self.valid_block_hash = Some(hash);
                self.step = ConsensusStep::Precommit;
                return self.cast_precommit(hash);
            }
        }

        if self.nil_prevote_quorum() >= quorum {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit([0u8; 32]);
        }

        Vec::new()
    }

    pub(crate) fn try_commit(&mut self) -> Vec<ConsensusEvent> {
        let quorum = self.effective_quorum();
        if self.step != ConsensusStep::Precommit && self.step != ConsensusStep::Commit {
            return Vec::new();
        }

        let hashes: HashSet<_> = self
            .precommits
            .values()
            .filter(|v| self.is_participating(v.validator))
            .map(|v| v.block_hash)
            .filter(|h| *h != [0u8; 32])
            .collect();

        for hash in hashes {
            if self.precommit_quorum_for(hash) >= quorum {
                if let Some(block) = self.proposal.clone() {
                    if block.proposal_hash() == hash {
                        // Any validator holding the proposal and a precommit
                        // quorum finalizes it. Waiting for the proposer let a
                        // crash at the wrong moment strand everyone else. This is
                        // safe because the block's identity does not depend on
                        // which valid quorum signed it.
                        return self.finalize(block);
                    }
                }
            }
        }

        if self.precommit_quorum_for([0u8; 32]) >= quorum {
            // No ceiling on how many rounds a height may take: with one,
            // enough failed rounds would stop the chain for good.
            if let Some(next) = self.round.checked_add(1) {
                return self.enter_round(next);
            }
        }

        Vec::new()
    }

    pub(crate) fn finalize(&mut self, mut block: Block) -> Vec<ConsensusEvent> {
        if block.header.height <= self.finalized_height {
            return Vec::new();
        }
        let proposal_hash = block.proposal_hash();
        let (participants, certificate) = self.build_commit_certificate(proposal_hash);
        block.commit_participants = participants;
        block.commit_precommits = certificate;
        self.commit_finalized_block(block)
    }

    /// Apply a finalized block received from the proposer (gossip/RPC catch-up).
    pub fn apply_external_finalized_block(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if block.header.height <= self.finalized_height {
            return Vec::new();
        }
        if block.header.height != self.finalized_height + 1 {
            tracing::warn!(
                height = block.header.height,
                expected = self.finalized_height + 1,
                "gossip: rejected finalized block: unexpected height"
            );
            return Vec::new();
        }
        if block.header.prev_hash != self.last_finalized_hash {
            tracing::warn!(
                height = block.header.height,
                expected = %hex4(&self.last_finalized_hash),
                got = %hex4(&block.header.prev_hash),
                "gossip: rejected finalized block: prev_hash does not link"
            );
            return Vec::new();
        }
        // A different local proposal is no reason to refuse: the block carries
        // a supermajority commit certificate, checked in `apply_block`, which
        // is proof that this block is the one the network decided. This node
        // may simply have been shown another proposal first, or be in a later
        // round. Refusing it would only leave the node waiting for the slower
        // sync path to hand it the same block.
        if let Some(local) = &self.proposal {
            if local.proposal_hash() != block.proposal_hash() {
                tracing::debug!(
                    height = block.header.height,
                    "gossip: finalized block differs from our local proposal; adopting it"
                );
            }
        }
        self.commit_finalized_block(block)
    }

    /// Apply a finalized block from gossip only when behind or confirming the same block.
    pub fn try_apply_gossip_finalized(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if block.header.height <= self.finalized_height {
            return Vec::new();
        }
        if self.height > block.header.height {
            return Vec::new();
        }
        self.apply_external_finalized_block(block)
    }

    /// Apply a finalized block received from peers (catch-up after downtime).
    ///
    /// Returns the durable [`ChainSnapshot`] for the caller (node layer) to
    /// persist. The snapshot is captured before any later `start_height` can
    /// drain pending evidence into a new proposal.
    pub fn apply_catch_up_block(
        &mut self,
        block: &Block,
    ) -> Result<ChainSnapshot, qubit_core::CoreError> {
        let expected = self.finalized_height + 1;
        if block.header.height != expected {
            return Err(qubit_core::CoreError::InvalidEncoding);
        }
        if block.header.prev_hash != self.last_finalized_hash {
            return Err(qubit_core::CoreError::InvalidEncoding);
        }
        self.state.apply_block(block)?;
        let applied_hashes: HashSet<_> = block.transactions.iter().map(|tx| tx.hash()).collect();
        self.mempool
            .retain(|tx| !applied_hashes.contains(&tx.hash()));
        self.prune_stale_mempool();
        self.finalized_height = block.header.height;
        self.drop_applied_evidence();
        self.last_finalized_hash = block.hash();
        self.last_commit = block.commit_precommits.clone();
        Ok(self.chain_snapshot())
    }

    /// Carry on from a verified state at `block`, skipping the blocks between.
    ///
    /// The caller has checked `state` against a checkpoint and saved it. What
    /// this node signed before stays in force for heights above `block`.
    pub fn adopt_checkpoint(&mut self, block: &Block, state: StateMachine) -> Vec<ConsensusEvent> {
        self.state = state;
        self.finalized_height = block.header.height;
        self.last_finalized_hash = block.hash();
        self.last_commit = block.commit_precommits.clone();
        // Collected against a state this node no longer has.
        self.mempool.clear();
        self.seen_tx_hashes = mempool::SeenHashes::default();
        self.pending_evidence.clear();
        self.pending_evidence_hashes.clear();
        self.prune_vote_slots();
        self.start_height(self.finalized_height + 1)
    }

    /// Catch up and rejoin live consensus at the next height.
    ///
    /// Emits a [`ConsensusEvent::Finalized`] carrying the snapshot so the node
    /// can persist the caught-up block; the node does NOT re-broadcast these
    /// (see the node's sync path), matching the prior behavior where catch-up
    /// persisted without gossiping.
    pub fn catch_up_block(&mut self, block: Block) -> Vec<ConsensusEvent> {
        let height = block.header.height;
        let snapshot = match self.apply_catch_up_block(&block) {
            Ok(snapshot) => snapshot,
            Err(e) => {
                // Do NOT discard the reason: a sync peer serving a plausible but
                // invalid block (forged commit_participants, tampered root, bad
                // linkage) must be as diagnosable as a rejected gossip block.
                tracing::warn!(
                    height,
                    error = %format!("{e:?}"),
                    "sync: rejected caught-up block failing verification"
                );
                return Vec::new();
            }
        };
        let mut events = vec![ConsensusEvent::Finalized {
            height,
            block,
            snapshot,
        }];
        if self.height <= self.finalized_height {
            events.extend(self.start_height(self.finalized_height + 1));
        }
        events
    }

    /// Forget queued evidence that a finalized block has applied, and evidence
    /// that can no longer be applied (its key is banned or has no stake left).
    fn drop_applied_evidence(&mut self) {
        let state = &self.state;
        let next = self.finalized_height + 1;
        self.pending_evidence.retain(|e| {
            !state.evidence_applied(&e.evidence_hash())
                && state.clone().apply_evidence_at(e, next).is_ok()
        });
    }

    pub(crate) fn commit_finalized_block(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if let Err(e) = self.state.apply_block(&block) {
            tracing::error!(
                height = block.header.height,
                txs = block.transactions.len(),
                error = ?e,
                "finalize: apply_block failed"
            );
            return Vec::new();
        }
        let applied_hashes: HashSet<_> = block.transactions.iter().map(|tx| tx.hash()).collect();
        self.mempool
            .retain(|tx| !applied_hashes.contains(&tx.hash()));
        self.prune_stale_mempool();
        self.finalized_height = block.header.height;
        self.drop_applied_evidence();
        self.last_finalized_hash = block.hash();
        self.last_commit = block.commit_precommits.clone();
        self.step = ConsensusStep::Commit;
        self.prune_vote_slots();

        // Snapshot BEFORE advancing: start_height may drain pending_evidence into
        // this proposer's next proposal, so the snapshot must be taken while the
        // finalized state (including queued evidence) is still intact. The node
        // layer persists this atomically with the block.
        let snapshot = self.chain_snapshot();

        let mut events = self.start_height(self.height + 1);
        events.push(ConsensusEvent::Finalized {
            height: block.header.height,
            block,
            snapshot,
        });
        events
    }
}

fn hex4(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}
