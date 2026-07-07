use std::collections::{HashMap, HashSet};

use qubit_crypto::DsaKeypair;

use qubit_core::block::Block;
use qubit_core::state::StateMachine;
use qubit_core::transaction::SignedTransaction;

use crate::keys;
use crate::message::{ConsensusMessage, SignedProposal, SignedVote, Vote, VoteType};
use crate::signing;
use crate::validator::{ValidatorId, ValidatorSet, QUORUM, VALIDATOR_COUNT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsensusStep {
    Propose,
    Prevote,
    Precommit,
    Commit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusEvent {
    Broadcast(ConsensusMessage),
    Finalized { height: u64, block: Block },
    EnterRound { height: u64, round: u32 },
}

/// Simplified Tendermint-style BFT state machine for Milestone 1.
pub struct ConsensusEngine {
    pub validator: ValidatorId,
    signing_key: DsaKeypair,
    height: u64,
    round: u32,
    step: ConsensusStep,
    locked_round: Option<u32>,
    locked_block_hash: Option<[u8; 32]>,
    valid_block_hash: Option<[u8; 32]>,
    proposal: Option<Block>,
    prevotes: HashMap<ValidatorId, Vote>,
    precommits: HashMap<ValidatorId, Vote>,
    state: StateMachine,
    finalized_height: u64,
    last_finalized_hash: [u8; 32],
    mempool: Vec<SignedTransaction>,
    seen_tx_hashes: HashSet<[u8; 32]>,
    finalized_chain: Vec<Block>,
    /// Ticks spent waiting for a proposal this round (incremented by periodic_tick).
    round_waiting_ticks: u32,
}

/// Main-loop ticks before non-proposers nil-vote (caller should tick every ~2s).
pub const PROPOSE_GRACE_TICKS: u32 = 6;

impl ConsensusEngine {
    pub fn new(validator: ValidatorId, state: StateMachine) -> Self {
        assert!(ValidatorSet::is_valid(validator));
        Self {
            validator,
            signing_key: keys::validator_keypair(validator),
            height: 0,
            round: 0,
            step: ConsensusStep::Propose,
            locked_round: None,
            locked_block_hash: None,
            valid_block_hash: None,
            proposal: None,
            prevotes: HashMap::new(),
            precommits: HashMap::new(),
            state,
            finalized_height: 0,
            last_finalized_hash: [0u8; 32],
            mempool: Vec::new(),
            seen_tx_hashes: HashSet::new(),
            finalized_chain: Vec::new(),
            round_waiting_ticks: 0,
        }
    }

    /// Initialize engine after applying dev genesis (height 0 already committed).
    pub fn with_genesis(validator: ValidatorId, state: StateMachine, genesis: &Block) -> Self {
        let mut engine = Self::new(validator, state);
        engine.finalized_height = genesis.header.height;
        engine.last_finalized_hash = genesis.hash();
        engine.finalized_chain.push(genesis.clone());
        engine
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn step(&self) -> ConsensusStep {
        self.step
    }

    pub fn state(&self) -> &StateMachine {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut StateMachine {
        &mut self.state
    }

    pub fn mempool(&self) -> &[SignedTransaction] {
        &self.mempool
    }

    pub fn last_finalized_hash(&self) -> [u8; 32] {
        self.last_finalized_hash
    }

    pub fn finalized_block(&self, height: u64) -> Option<&Block> {
        self.finalized_chain.get(height as usize)
    }

    pub fn status(&self) -> (u64, [u8; 32]) {
        (self.finalized_height, self.state.state_root())
    }

    pub fn prevote_count(&self) -> usize {
        self.prevotes.len()
    }

    pub fn precommit_count(&self) -> usize {
        self.precommits.len()
    }

    /// Called periodically (~2s) from the node main loop.
    pub fn periodic_tick(&mut self) -> Vec<ConsensusEvent> {
        if self.step == ConsensusStep::Propose && self.proposal.is_none() {
            self.round_waiting_ticks += 1;
            if self.round_waiting_ticks >= PROPOSE_GRACE_TICKS {
                self.step = ConsensusStep::Prevote;
                return self.cast_prevote();
            }
        }
        Vec::new()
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
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(SignedVote {
                vote: vote.clone(),
                signature: signing::sign_vote(vote, &self.signing_key),
            })));
        }
        if let Some(vote) = self.precommits.get(&self.validator) {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(SignedVote {
                vote: vote.clone(),
                signature: signing::sign_vote(vote, &self.signing_key),
            })));
        }
        events
    }

    pub fn pending_mempool_txs(&self) -> Vec<SignedTransaction> {
        self.mempool.clone()
    }

    /// Rebuild engine state from dev genesis (used when peer chain diverged).
    pub fn rebuild_from_genesis(validator: ValidatorId) -> Self {
        let (state, genesis) = qubit_core::dev_genesis();
        Self::with_genesis(validator, state, &genesis)
    }

    pub fn validator_id(&self) -> ValidatorId {
        self.validator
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
        self.state.validate_transaction(&tx)?;
        self.seen_tx_hashes.insert(hash);
        self.mempool.push(tx);
        Ok(Vec::new())
    }

    /// Accept a signed transaction into the mempool after validation.
    pub fn submit_transaction(&mut self, tx: SignedTransaction) -> Result<(), qubit_core::CoreError> {
        self.ingest_transaction(tx).map(|_| ())
    }

    pub fn start_height(&mut self, height: u64) -> Vec<ConsensusEvent> {
        self.height = height;
        self.enter_round(0)
    }

    /// Apply a finalized block received from peers (catch-up after downtime).
    pub fn apply_catch_up_block(&mut self, block: &Block) -> Result<(), qubit_core::CoreError> {
        let expected = self.finalized_height + 1;
        if block.header.height != expected {
            return Err(qubit_core::CoreError::InvalidEncoding);
        }
        if block.header.prev_hash != self.last_finalized_hash {
            return Err(qubit_core::CoreError::InvalidEncoding);
        }
        self.state.apply_block(block)?;
        let applied_hashes: HashSet<_> = block.transactions.iter().map(|tx| tx.hash()).collect();
        self.mempool.retain(|tx| !applied_hashes.contains(&tx.hash()));
        self.finalized_height = block.header.height;
        self.last_finalized_hash = block.hash();
        self.finalized_chain.push(block.clone());
        Ok(())
    }

    /// Catch up and rejoin live consensus at the next height.
    pub fn catch_up_block(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if self.apply_catch_up_block(&block).is_err() {
            return Vec::new();
        }
        self.start_height(self.finalized_height + 1)
    }

    /// Apply a finalized block from gossip only when behind or confirming the same block.
    pub fn try_apply_gossip_finalized(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if block.header.height <= self.finalized_height {
            return Vec::new();
        }
        if block.header.height != self.finalized_height + 1 {
            return Vec::new();
        }
        if block.header.prev_hash != self.last_finalized_hash {
            return Vec::new();
        }
        if self.height == block.header.height {
            if let Some(local) = &self.proposal {
                if local.hash() != block.hash() && !self.prevotes.is_empty() {
                    return Vec::new();
                }
            }
        }
        if self.height > block.header.height {
            return Vec::new();
        }
        self.catch_up_block(block)
    }

    fn enter_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        self.round = round;
        self.step = ConsensusStep::Propose;
        self.proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.round_waiting_ticks = 0;

        let mut events = vec![ConsensusEvent::EnterRound {
            height: self.height,
            round: self.round,
        }];

        if ValidatorSet::proposer(self.height, self.round) == self.validator {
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

    fn sign_proposal(&self, block: Block) -> SignedProposal {
        let proposer = self.validator;
        let signature = signing::sign_proposal(
            self.height,
            self.round,
            proposer,
            &block.hash(),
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

    pub fn build_proposal_block(&mut self) -> Option<Block> {
        let mut txs = Vec::new();
        for tx in &self.mempool {
            if self.state.validate_transaction(tx).is_ok() {
                txs.push(tx.clone());
            }
        }

        Some(Block {
            header: qubit_core::block::BlockHeader {
                height: self.height,
                prev_hash: self.last_finalized_hash,
                state_root: self.state.state_root(),
                proposer: ValidatorSet::proposer(self.height, self.round),
                timestamp: self.height,
            },
            transactions: txs,
        })
    }

    pub fn handle_message(&mut self, msg: ConsensusMessage) -> Vec<ConsensusEvent> {
        match msg {
            ConsensusMessage::Proposal(proposal) => self.handle_proposal(proposal),
            ConsensusMessage::Vote(vote) => self.handle_vote(vote),
        }
    }

    fn handle_proposal(&mut self, proposal: SignedProposal) -> Vec<ConsensusEvent> {
        if proposal.height != self.height || proposal.round != self.round {
            return Vec::new();
        }
        if ValidatorSet::proposer(proposal.height, proposal.round) != proposal.proposer {
            return Vec::new();
        }
        if !proposal.verify() {
            return Vec::new();
        }
        if proposal.block.header.prev_hash != self.last_finalized_hash {
            return Vec::new();
        }

        self.proposal = Some(proposal.block);
        if self.step == ConsensusStep::Propose {
            self.step = ConsensusStep::Prevote;
            return self.cast_prevote();
        }
        Vec::new()
    }

    fn cast_prevote(&mut self) -> Vec<ConsensusEvent> {
        let block_hash = self
            .proposal
            .as_ref()
            .map(|b| b.hash())
            .unwrap_or([0u8; 32]);
        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: self.height,
            round: self.round,
            block_hash,
            validator: self.validator,
        };
        let signed = self.sign_vote(&vote);
        self.record_prevote(vote);
        let mut events = vec![ConsensusEvent::Broadcast(ConsensusMessage::Vote(signed))];
        events.extend(self.try_precommit());
        events
    }

    fn cast_precommit(&mut self, block_hash: [u8; 32]) -> Vec<ConsensusEvent> {
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height: self.height,
            round: self.round,
            block_hash,
            validator: self.validator,
        };
        let signed = self.sign_vote(&vote);
        self.record_precommit(vote);
        let mut events = vec![ConsensusEvent::Broadcast(ConsensusMessage::Vote(signed))];
        events.extend(self.try_commit());
        events
    }

    fn sign_vote(&self, vote: &Vote) -> SignedVote {
        SignedVote {
            vote: vote.clone(),
            signature: signing::sign_vote(vote, &self.signing_key),
        }
    }

    fn handle_vote(&mut self, signed: SignedVote) -> Vec<ConsensusEvent> {
        if signed.vote.height != self.height || signed.vote.round != self.round {
            return Vec::new();
        }
        if !ValidatorSet::is_valid(signed.vote.validator) {
            return Vec::new();
        }
        if !signed.verify() {
            return Vec::new();
        }

        match signed.vote.vote_type {
            VoteType::Prevote => {
                self.record_prevote(signed.vote);
                self.try_precommit()
            }
            VoteType::Precommit => {
                self.record_precommit(signed.vote);
                self.try_commit()
            }
        }
    }

    fn record_prevote(&mut self, vote: Vote) {
        self.prevotes.insert(vote.validator, vote);
    }

    fn record_precommit(&mut self, vote: Vote) {
        self.precommits.insert(vote.validator, vote);
    }

    fn prevote_quorum_for(&self, hash: [u8; 32]) -> usize {
        self.prevotes
            .values()
            .filter(|v| v.block_hash == hash)
            .count()
    }

    fn precommit_quorum_for(&self, hash: [u8; 32]) -> usize {
        self.precommits
            .values()
            .filter(|v| v.block_hash == hash)
            .count()
    }

    fn try_precommit(&mut self) -> Vec<ConsensusEvent> {
        if self.step != ConsensusStep::Prevote {
            return Vec::new();
        }

        let proposal_hash = self.proposal.as_ref().map(|b| b.hash());
        if let Some(hash) = proposal_hash {
            if self.prevote_quorum_for(hash) >= QUORUM {
                self.valid_block_hash = Some(hash);
                self.locked_round = Some(self.round);
                self.locked_block_hash = Some(hash);
                self.step = ConsensusStep::Precommit;
                return self.cast_precommit(hash);
            }
        }

        let nil_count = self
            .prevotes
            .values()
            .filter(|v| v.block_hash == [0u8; 32])
            .count();
        if nil_count >= QUORUM {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit([0u8; 32]);
        }

        Vec::new()
    }

    fn try_commit(&mut self) -> Vec<ConsensusEvent> {
        if self.step != ConsensusStep::Precommit && self.step != ConsensusStep::Commit {
            return Vec::new();
        }

        let hashes: HashSet<_> = self
            .precommits
            .values()
            .map(|v| v.block_hash)
            .filter(|h| *h != [0u8; 32])
            .collect();

        for hash in hashes {
            if self.precommit_quorum_for(hash) >= QUORUM {
                if let Some(block) = self.proposal.clone() {
                    if block.hash() == hash {
                        return self.finalize(block);
                    }
                }
            }
        }

        if self.precommit_quorum_for([0u8; 32]) >= QUORUM {
            let next = self.round + 1;
            if next < VALIDATOR_COUNT as u32 * 10 {
                return self.enter_round(next);
            }
        }

        Vec::new()
    }

    fn finalize(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if block.header.height <= self.finalized_height {
            return Vec::new();
        }
        if let Err(e) = self.state.apply_block(&block) {
            eprintln!(
                "finalize: apply_block failed at height {} ({} txs): {e:?}",
                block.header.height,
                block.transactions.len()
            );
            return Vec::new();
        }
        let applied_hashes: HashSet<_> = block.transactions.iter().map(|tx| tx.hash()).collect();
        self.mempool.retain(|tx| !applied_hashes.contains(&tx.hash()));
        self.finalized_height = block.header.height;
        self.last_finalized_hash = block.hash();
        self.finalized_chain.push(block.clone());
        self.step = ConsensusStep::Commit;

        let mut events = self.start_height(self.height + 1);
        events.push(ConsensusEvent::Finalized {
            height: block.header.height,
            block,
        });
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_core::dev_genesis;
    use qubit_core::genesis::DEV_GENESIS_BALANCE;
    use qubit_core::{dev_keypair, Address, Transaction};

    fn collect_broadcasts(events: Vec<ConsensusEvent>) -> Vec<ConsensusMessage> {
        events
            .into_iter()
            .filter_map(|e| match e {
                ConsensusEvent::Broadcast(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    fn run_consensus_until<F>(engines: &mut [ConsensusEngine], mut done: F)
    where
        F: FnMut(&[ConsensusEngine]) -> bool,
    {
        let mut pending = Vec::new();
        for e in engines.iter_mut() {
            pending.extend(collect_broadcasts(e.start_height(1)));
        }

        for step in 0..200 {
            if done(engines) {
                return;
            }
            if pending.is_empty() {
                for e in engines.iter_mut() {
                    for _ in 0..super::PROPOSE_GRACE_TICKS {
                        pending.extend(collect_broadcasts(e.periodic_tick()));
                    }
                }
            }
            let mut next = Vec::new();
            for msg in std::mem::take(&mut pending) {
                for e in engines.iter_mut() {
                    next.extend(collect_broadcasts(e.handle_message(msg.clone())));
                }
            }
            pending = next;
            if pending.is_empty() && step % 5 == 4 {
                for e in engines.iter_mut() {
                    for _ in 0..super::PROPOSE_GRACE_TICKS {
                        pending.extend(collect_broadcasts(e.periodic_tick()));
                    }
                }
            }
        }
    }

    #[test]
    fn four_validators_finalize_block() {
        let (state, genesis) = dev_genesis();
        let mut engines: Vec<_> = (0..4)
            .map(|v| ConsensusEngine::with_genesis(v, state.clone(), &genesis))
            .collect();

        run_consensus_until(&mut engines, |engines| {
            engines.iter().filter(|e| e.finalized_height() >= 1).count() >= QUORUM
        });

        assert!(
            engines.iter().filter(|e| e.finalized_height() >= 1).count() >= QUORUM,
            "expected quorum of validators to finalize at least one block"
        );
    }

    #[test]
    fn proposer_is_round_robin() {
        assert_eq!(ValidatorSet::proposer(5, 0), 1);
        assert_eq!(ValidatorSet::proposer(5, 1), 2);
    }

    #[test]
    fn three_validators_continue_when_one_absent() {
        let (state, genesis) = dev_genesis();
        let mut engines: Vec<_> = (0..3)
            .map(|v| ConsensusEngine::with_genesis(v, state.clone(), &genesis))
            .collect();

        run_consensus_until(&mut engines, |engines| {
            engines.iter().filter(|e| e.finalized_height() >= 2).count() >= QUORUM
        });

        assert!(
            engines.iter().filter(|e| e.finalized_height() >= 2).count() >= QUORUM,
            "3 live validators should keep finalizing when the 4th is absent"
        );
    }

    #[test]
    fn four_validators_finalize_transfer() {
        let (state, genesis) = dev_genesis();
        let mut engines: Vec<_> = (0..4)
            .map(|v| ConsensusEngine::with_genesis(v, state.clone(), &genesis))
            .collect();

        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx_body = Transaction {
            sender: sender.public.0,
            recipient,
            value: 100,
            nonce: 0,
        };
        let sig = sender.sign(&tx_body.signing_bytes());
        let signed = SignedTransaction {
            tx: tx_body,
            signature: sig.0,
        };

        for e in engines.iter_mut() {
            e.submit_transaction(signed.clone()).unwrap();
        }

        run_consensus_until(&mut engines, |engines| {
            let recipient = Address::from_public_key(&dev_keypair(1).public.0);
            engines.iter().any(|e| {
                e.state()
                    .account(&recipient)
                    .map(|a| a.balance > DEV_GENESIS_BALANCE)
                    .unwrap_or(false)
            })
        });

        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let finalized = engines
            .iter()
            .filter(|e| {
                e.state()
                    .account(&recipient)
                    .map(|a| a.balance == DEV_GENESIS_BALANCE + 100)
                    .unwrap_or(false)
            })
            .count();
        assert!(
            finalized >= QUORUM,
            "expected quorum validators to apply transfer, got {finalized}"
        );
    }

    #[test]
    fn mempool_tx_included_in_block() {
        let (state, genesis) = dev_genesis();
        let mut engine = ConsensusEngine::with_genesis(0, state, &genesis);

        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx_body = Transaction {
            sender: sender.public.0,
            recipient,
            value: 100,
            nonce: 0,
        };
        let sig = sender.sign(&tx_body.signing_bytes());
        let signed = SignedTransaction {
            tx: tx_body,
            signature: sig.0,
        };
        engine.submit_transaction(signed).unwrap();

        let block = engine.build_proposal_block().unwrap();
        assert_eq!(block.transactions.len(), 1);
        assert_eq!(block.header.prev_hash, genesis.hash());
    }

    #[test]
    fn forged_vote_is_rejected_and_does_not_count() {
        let (state, genesis) = dev_genesis();
        // Validator 2 is not proposer at height 1 round 0.
        let mut engine = ConsensusEngine::with_genesis(2, state, &genesis);
        engine.start_height(1);

        let vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: [9u8; 32],
            validator: 0,
        };
        let forged = SignedVote {
            vote,
            signature: [0u8; qubit_crypto::DSA_SIG_LEN],
        };
        assert!(!forged.verify());

        engine.handle_message(ConsensusMessage::Vote(forged));
        assert_eq!(engine.prevote_count(), 0);
    }

    #[test]
    fn wrong_validator_signature_does_not_count_toward_quorum() {
        let (state, genesis) = dev_genesis();
        let mut proposer = ConsensusEngine::with_genesis(1, state.clone(), &genesis);
        let mut observer = ConsensusEngine::with_genesis(2, state, &genesis);
        observer.start_height(1);

        let pending = collect_broadcasts(proposer.start_height(1));
        let proposal_msg = pending
            .into_iter()
            .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
            .expect("signed proposal");

        observer.handle_message(proposal_msg);
        assert_eq!(observer.prevote_count(), 1, "observer self-prevote only");

        let proposal_hash = observer.proposal.as_ref().unwrap().hash();

        for vid in [1u8] {
            let vote = Vote {
                vote_type: VoteType::Prevote,
                height: 1,
                round: 0,
                block_hash: proposal_hash,
                validator: vid,
            };
            let sig = signing::sign_vote(&vote, &keys::validator_keypair(vid));
            observer.handle_message(ConsensusMessage::Vote(SignedVote {
                vote,
                signature: sig,
            }));
        }

        let forged_vote = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: proposal_hash,
            validator: 3,
        };
        let bad_sig = signing::sign_vote(&forged_vote, &keys::validator_keypair(0));
        observer.handle_message(ConsensusMessage::Vote(SignedVote {
            vote: forged_vote,
            signature: bad_sig,
        }));

        assert_eq!(
            observer.prevote_count(),
            2,
            "forged vote must not be counted toward quorum"
        );
        assert!(
            observer.step() != ConsensusStep::Precommit,
            "quorum must not be reached with a forged vote substituting for validator 3"
        );
    }

    #[test]
    fn unsigned_proposal_is_rejected() {
        let (state, genesis) = dev_genesis();
        // Validator 2 is not proposer at height 1 round 0.
        let mut engine = ConsensusEngine::with_genesis(2, state, &genesis);
        engine.start_height(1);

        let mut block = genesis;
        block.header.height = 1;
        block.header.proposer = 0;
        let unsigned = SignedProposal {
            height: 1,
            round: 0,
            proposer: 0,
            block,
            signature: [0u8; qubit_crypto::DSA_SIG_LEN],
        };
        assert!(!unsigned.verify());
        engine.handle_message(ConsensusMessage::Proposal(unsigned));
        assert!(engine.proposal.is_none());
    }
}
