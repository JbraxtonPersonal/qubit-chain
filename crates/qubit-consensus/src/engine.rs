use std::collections::{HashMap, HashSet};

use qubit_core::block::Block;
use qubit_core::state::StateMachine;
use qubit_core::transaction::SignedTransaction;

use crate::message::{ConsensusMessage, Proposal, Vote, VoteType};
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

    /// Re-gossip the current round's messages (helps after slow peer connect).
    pub fn rebroadcast_pending(&self) -> Vec<ConsensusEvent> {
        let mut events = Vec::new();
        if let Some(block) = &self.proposal {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Proposal(
                Proposal {
                    height: self.height,
                    round: self.round,
                    proposer: self.validator,
                    block: block.clone(),
                },
            )));
        }
        if let Some(vote) = self.prevotes.get(&self.validator) {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(vote.clone())));
        }
        if let Some(vote) = self.precommits.get(&self.validator) {
            events.push(ConsensusEvent::Broadcast(ConsensusMessage::Vote(vote.clone())));
        }
        events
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
                let proposal = Proposal {
                    height: self.height,
                    round: self.round,
                    proposer: self.validator,
                    block: block.clone(),
                };
                self.proposal = Some(block);
                self.step = ConsensusStep::Prevote;
                events.push(ConsensusEvent::Broadcast(ConsensusMessage::Proposal(proposal)));
                events.extend(self.cast_prevote());
            }
        }

        events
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

    fn handle_proposal(&mut self, proposal: Proposal) -> Vec<ConsensusEvent> {
        if proposal.height != self.height || proposal.round != self.round {
            return Vec::new();
        }
        if ValidatorSet::proposer(proposal.height, proposal.round) != proposal.proposer {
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
        self.record_prevote(vote.clone());
        let mut events = vec![ConsensusEvent::Broadcast(ConsensusMessage::Vote(vote))];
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
        self.record_precommit(vote.clone());
        let mut events = vec![ConsensusEvent::Broadcast(ConsensusMessage::Vote(vote))];
        events.extend(self.try_commit());
        events
    }

    fn handle_vote(&mut self, vote: Vote) -> Vec<ConsensusEvent> {
        if vote.height != self.height || vote.round != self.round {
            return Vec::new();
        }
        if !ValidatorSet::is_valid(vote.validator) {
            return Vec::new();
        }

        match vote.vote_type {
            VoteType::Prevote => {
                self.record_prevote(vote);
                self.try_precommit()
            }
            VoteType::Precommit => {
                self.record_precommit(vote);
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
}
