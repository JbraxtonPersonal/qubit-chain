//! Transaction intake and proposal-block assembly from the mempool.

use super::*;
use qubit_core::block::MAX_TRANSACTIONS_PER_BLOCK;
use qubit_core::codec::Encode;
use std::collections::VecDeque;

/// How much a node holds while transactions wait for a block.
#[derive(Clone, Copy, Debug)]
pub struct MempoolLimits {
    /// Most transactions held.
    pub max_txs: usize,
    /// Most encoded bytes held. Signatures are large, so this is the bound
    /// that bites first.
    pub max_bytes: usize,
    /// Most transactions one sender may have waiting. Stops one account from
    /// filling the pool.
    pub max_per_sender: usize,
}

impl MempoolLimits {
    pub const DEFAULT: MempoolLimits = MempoolLimits {
        max_txs: 10_000,
        max_bytes: 32 * 1024 * 1024,
        max_per_sender: 64,
    };
}

impl Default for MempoolLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How many transaction hashes are remembered to ignore repeats.
pub const SEEN_HASHES_MAX: usize = 100_000;

/// Hashes recently seen, oldest forgotten first. Only a repeat filter: a
/// transaction that is forgotten and sent again is checked against state like
/// any other, and its nonce makes a replay of an applied one fail.
#[derive(Clone, Debug, Default)]
pub struct SeenHashes {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl SeenHashes {
    pub fn from_hashes(hashes: impl IntoIterator<Item = [u8; 32]>) -> Self {
        let mut seen = Self::default();
        for hash in hashes {
            seen.insert(hash);
        }
        seen
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.set.contains(hash)
    }

    pub fn insert(&mut self, hash: [u8; 32]) {
        if self.set.insert(hash) {
            self.order.push_back(hash);
            while self.order.len() > SEEN_HASHES_MAX {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

fn encoded_len(tx: &SignedTransaction) -> usize {
    let mut buf = Vec::new();
    tx.encode(&mut buf);
    buf.len()
}

impl ConsensusEngine {
    /// Make room for `tx` or say why not. Called before it is stored, after it
    /// has been validated. When the pool is full the transaction that pays the
    /// lowest tip is the one dropped, and only if the newcomer pays more, so a
    /// flood of free transactions cannot push out paying ones.
    pub(super) fn make_room_for(
        &mut self,
        tx: &SignedTransaction,
    ) -> Result<(), qubit_core::CoreError> {
        use qubit_core::CoreError::MempoolRefused;
        let sender_count = self
            .mempool
            .iter()
            .filter(|t| t.tx.sender == tx.tx.sender)
            .count();
        let limits = self.mempool_limits;
        if sender_count >= limits.max_per_sender {
            return Err(MempoolRefused(
                "this sender already has the most allowed waiting",
            ));
        }
        let incoming = encoded_len(tx);
        let mut bytes: usize = self.mempool.iter().map(encoded_len).sum();
        while self.mempool.len() >= limits.max_txs || bytes + incoming > limits.max_bytes {
            // Lowest tip; among equals the newest, so older ones keep their place.
            let Some((index, lowest)) = self
                .mempool
                .iter()
                .enumerate()
                .min_by_key(|(i, t)| (t.tx.tip, std::cmp::Reverse(*i)))
            else {
                return Err(MempoolRefused("the transaction is larger than the pool"));
            };
            if tx.tx.tip <= lowest.tx.tip {
                return Err(MempoolRefused("the pool is full"));
            }
            bytes -= encoded_len(lowest);
            self.mempool.remove(index);
        }
        Ok(())
    }

    /// Drop waiting transactions that can never apply because their sender's
    /// nonce has moved past them. Cheap (no signature check), so it runs on
    /// every finalized block.
    pub(super) fn prune_stale_mempool(&mut self) {
        let state = &self.state;
        self.mempool.retain(|tx| {
            let sender = qubit_core::account::Address::from_public_key(&tx.tx.sender);
            state.account(&sender).map_or(0, |a| a.nonce) <= tx.tx.nonce
        });
    }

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
        self.make_room_for(&tx)?;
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
