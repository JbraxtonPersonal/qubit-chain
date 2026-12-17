//! Transaction intake and proposal-block assembly from the mempool.

use super::*;
use qubit_core::block::MAX_TRANSACTIONS_PER_BLOCK;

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
        self.state
            .validate_transaction(&tx, self.state.tx_context(self.height))?;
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
        // Every block above height 1 must carry the commit of its parent. An
        // engine that lost it (restarted without reloading the tip) must stay
        // quiet rather than propose a block every peer will reject.
        if self.height >= 2 && self.last_commit.is_empty() {
            tracing::error!(
                height = self.height,
                "cannot propose: the previous block's commit is not loaded"
            );
            return None;
        }

        // A locked proposer re-proposes its locked block unchanged, so the
        // network converges on it instead of splitting across new blocks.
        if let Some(block) = &self.locked_block {
            if block.header.height == self.height {
                return Some(block.clone());
            }
        }

        // Choose transactions by applying them one after another to a scratch
        // copy of the state. Checking each against the committed state alone let
        // two valid transfers with the same nonce both in, and then the whole
        // proposal failed its preview and this proposer produced nothing.
        let mut scratch = self.state.clone();
        let ctx = self.state.tx_context(self.height);

        // Evidence goes first on the scratch copy, in the order a block applies
        // it, so what is chosen here is what the block will accept: a key that
        // an earlier item in the same block already banned, or one that has
        // nothing left to punish, is left out. It stays queued until a block
        // that carries it is finalized, so a proposal that fails or loses its
        // round does not lose it.
        let evidence: Vec<_> = self
            .pending_evidence
            .iter()
            .filter(|e| scratch.apply_evidence_at(e, self.height).is_ok())
            .take(MAX_EVIDENCE_PER_BLOCK)
            .cloned()
            .collect();

        let mut txs = Vec::new();
        for tx in &self.mempool {
            if txs.len() >= MAX_TRANSACTIONS_PER_BLOCK {
                break;
            }
            if scratch.apply_transaction(tx, ctx).is_ok() {
                txs.push(tx.clone());
            }
        }

        let mut block = Block {
            header: BlockHeader {
                protocol_version: self.state.protocol_version_at(self.height),
                height: self.height,
                prev_hash: self.last_finalized_hash,
                state_root: [0u8; 32],
                proposer: self.proposer_now(),
                timestamp: self.height,
            },
            transactions: txs,
            evidence,
            last_commit_precommits: self.last_commit.clone(),
            commit_participants: qubit_core::ValidatorBitmap::default(),
            commit_precommits: Vec::new(),
        };

        let state_root = self.state.preview_state_root_after_proposal(&block).ok()?;
        block.header.state_root = state_root;
        Some(block)
    }
}
