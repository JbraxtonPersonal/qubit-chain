//! Transaction intake and proposal-block assembly from the mempool.

use super::*;

impl ConsensusEngine {
    pub fn has_tx(&self, hash: &[u8; 32]) -> bool {
        self.seen_tx_hashes.contains(hash)
    }

    /// Accept a signed transaction into the mempool and return follow-up events.
    pub fn ingest_transaction(
        &mut self,
        tx: SignedTransaction,
    ) -> Result<Vec<ConsensusEvent>, qubit_core::CoreError> {
        let hash = tx.hash();
        if self.seen_tx_hashes.contains(&hash) {
            return Ok(Vec::new());
        }
        self.state.validate_transaction(&tx)?;
        self.seen_tx_hashes.insert(hash);
        self.mempool.push(tx);
        Ok(Vec::new())
    }

    /// Accept a signed transaction into the mempool after validation.
    pub fn submit_transaction(
        &mut self,
        tx: SignedTransaction,
    ) -> Result<(), qubit_core::CoreError> {
        self.ingest_transaction(tx).map(|_| ())
    }

    pub fn pending_mempool_txs(&self) -> Vec<SignedTransaction> {
        self.mempool.clone()
    }

    pub fn build_proposal_block(&mut self) -> Option<Block> {
        let mut txs = Vec::new();
        for tx in &self.mempool {
            if self.state.validate_transaction(tx).is_ok() {
                txs.push(tx.clone());
            }
        }

        let take = self.pending_evidence.len().min(MAX_EVIDENCE_PER_BLOCK);
        let evidence: Vec<_> = self.pending_evidence.drain(..take).collect();

        let mut block = Block {
            header: BlockHeader {
                height: self.height,
                prev_hash: self.last_finalized_hash,
                state_root: [0u8; 32],
                proposer: ValidatorSet::proposer(self.height, self.round),
                timestamp: self.height,
            },
            transactions: txs,
            evidence,
            commit_participants: 0,
            commit_precommits: Vec::new(),
        };

        let state_root = self.state.preview_state_root_after_proposal(&block).ok()?;
        block.header.state_root = state_root;
        Some(block)
    }
}
