use std::collections::{HashMap, HashSet};

use qubit_crypto::DsaKeypair;

use qubit_core::block::Block;
use qubit_core::evidence::{EquivocationEvidence, MAX_EVIDENCE_PER_BLOCK};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugView {
    pub live_height: u64,
    pub round: u32,
    pub step: ConsensusStep,
    pub mempool_len: u32,
    pub finalized_height: u64,
    pub has_proposal: bool,
    pub proposal_txs: u32,
    pub prevote_count: u32,
    pub precommit_count: u32,
    pub block_prevotes: u32,
    pub nil_prevotes: u32,
    pub block_precommits: u32,
    pub nil_precommits: u32,
    pub absent_count: u8,
    pub active_count: u8,
    pub min_active_floor: u8,
    pub halted_insufficient_validators: bool,
    pub quorum: u8,
    pub expected_proposer: ValidatorId,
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
    /// Peers confirmed unreachable (e.g. killed validator); votes do not count toward quorum.
    absent_validators: HashSet<ValidatorId>,

    signed_prevotes: HashMap<ValidatorId, SignedVote>,
    signed_precommits: HashMap<ValidatorId, SignedVote>,
    pending_evidence: Vec<EquivocationEvidence>,
    pending_evidence_hashes: HashSet<[u8; 32]>,
    halted_insufficient_validators: bool,
    /// Optional durable store. When present, every finalization is persisted
    /// atomically (block + state snapshot in one transaction) before the engine
    /// advances to the next height. `None` keeps the engine purely in-memory,
    /// which is the mode all unit tests use.
    store: Option<qubit_storage::ChainStore>,
}

/// Main-loop ticks before non-proposers nil-vote (caller should tick every ~2s).
pub const PROPOSE_GRACE_TICKS: u32 = 4;
/// Extra patience while mempools hold txs waiting for the proposer's block.
const MEMPOOL_PROPOSE_GRACE_TICKS: u32 = 12;

/// Phase-1 placeholder safety floor:
/// require at least ceil(2/3 * N_genesis) active validators before allowing
/// any new finalization.
///
/// IMPORTANT: placeholder pending governance/tokenomics review.
fn min_active_validator_floor(total_validators: usize) -> usize {
    (2 * total_validators).div_ceil(3)
}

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
            absent_validators: HashSet::new(),

            signed_prevotes: HashMap::new(),
            signed_precommits: HashMap::new(),
            pending_evidence: Vec::new(),
            pending_evidence_hashes: HashSet::new(),
            halted_insufficient_validators: false,
            store: None,
        }
    }

    /// Initialize engine after applying dev genesis (height 0 already committed).
    pub fn with_genesis(validator: ValidatorId, mut state: StateMachine, genesis: &Block) -> Self {
        let _ = state
            .apply_block(genesis)
            .expect("genesis block must apply cleanly");
        let mut engine = Self::new(validator, state);
        engine.finalized_height = genesis.header.height;
        engine.last_finalized_hash = genesis.hash();
        engine.finalized_chain.push(genesis.clone());
        engine
    }

    /// Rebuild an engine directly from a durable snapshot loaded off disk.
    ///
    /// `chain` must be the contiguous finalized blocks `0..=finalized_height`
    /// (used to serve peers and confirm linkage). The reconstructed engine
    /// resumes at the persisted `finalized_height` with the exact prior state,
    /// pending evidence, and mempool — no genesis reset, no history replay.
    pub fn from_snapshot(
        validator: ValidatorId,
        snapshot: qubit_storage::ChainSnapshot,
        chain: Vec<Block>,
    ) -> Self {
        let state = StateMachine::from_snapshot(snapshot.state);
        let mut engine = Self::new(validator, state);
        engine.finalized_height = snapshot.finalized_height;
        engine.last_finalized_hash = snapshot.last_finalized_hash;
        engine.finalized_chain = chain;
        engine.mempool = snapshot.mempool;
        engine.seen_tx_hashes = engine.mempool.iter().map(|tx| tx.hash()).collect();
        engine.pending_evidence_hashes =
            snapshot.pending_evidence.iter().map(|e| e.evidence_hash()).collect();
        engine.pending_evidence = snapshot.pending_evidence;
        engine
    }

    /// Attach a durable store so subsequent finalizations persist. Existing
    /// in-memory finalized state is not re-persisted here; callers that start
    /// from genesis should call [`ConsensusEngine::persist_head`] once after
    /// attaching to record the genesis block.
    pub fn attach_store(&mut self, store: qubit_storage::ChainStore) {
        self.store = Some(store);
    }

    /// Detach and return the durable store, if any. Used when an engine is
    /// discarded and rebuilt (e.g. divergence recovery) so the same store can be
    /// re-attached to the replacement engine — otherwise persistence would
    /// silently stop after a rebuild.
    pub fn take_store(&mut self) -> Option<qubit_storage::ChainStore> {
        self.store.take()
    }

    /// Persist the current finalized head (block at `finalized_height`) plus the
    /// current state snapshot. Used once on first-run to record genesis; the
    /// normal finalization path persists automatically.
    pub fn persist_head(&self) {
        if let Some(block) = self.finalized_chain.get(self.finalized_height as usize) {
            self.persist_finalized(&block.clone());
        }
    }

    /// Atomically persist a finalized block together with the resulting state
    /// snapshot. A persistence failure is logged but does not panic: in-memory
    /// state has already advanced, and on the next restart the node recovers the
    /// missing tail from peers rather than serving corrupt local state.
    fn persist_finalized(&self, block: &Block) {
        let Some(store) = &self.store else {
            return;
        };
        let snapshot = qubit_storage::ChainSnapshot::new(
            self.finalized_height,
            self.last_finalized_hash,
            self.state.export_snapshot(),
            self.pending_evidence.clone(),
            self.mempool.clone(),
        );
        if let Err(e) = store.commit_block(block, &snapshot) {
            eprintln!(
                "PERSIST ERROR: failed to durably store finalized height {}: {e}",
                block.header.height
            );
        }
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

    pub fn halted_insufficient_validators(&self) -> bool {
        self.halted_insufficient_validators
    }

    pub fn prevote_count(&self) -> usize {
        self.prevotes.len()
    }

    pub fn precommit_count(&self) -> usize {
        self.precommits.len()
    }

    /// Snapshot for integration-test diagnostics.
    pub fn debug_view(&self) -> DebugView {
        let nil = [0u8; 32];
        let proposal_hash = self.proposal.as_ref().map(|b| b.proposal_hash());
        let block_prevotes = proposal_hash
            .map(|h| self.prevote_quorum_for(h))
            .unwrap_or(0);
        let block_precommits = proposal_hash
            .map(|h| self.precommit_quorum_for(h))
            .unwrap_or(0);
        let active_count = self.participating_count();
        let min_active_floor = self.min_active_floor();
        let quorum_display = if self.has_min_active_validators() {
            self.effective_quorum()
        } else {
            0
        };
        DebugView {
            live_height: self.height,
            round: self.round,
            step: self.step,
            mempool_len: self.mempool.len() as u32,
            finalized_height: self.finalized_height,
            has_proposal: self.proposal.is_some(),
            proposal_txs: self.proposal.as_ref().map(|b| b.transactions.len()).unwrap_or(0) as u32,
            prevote_count: self.prevotes.len() as u32,
            precommit_count: self.precommits.len() as u32,
            block_prevotes: block_prevotes as u32,
            nil_prevotes: self.nil_prevote_quorum() as u32,
            block_precommits: block_precommits as u32,
            nil_precommits: self
                .precommits
                .values()
                .filter(|v| v.block_hash == nil && self.is_participating(v.validator))
                .count() as u32,
            absent_count: self.absent_validators.len() as u8,
            active_count: active_count as u8,
            min_active_floor: min_active_floor as u8,
            halted_insufficient_validators: self.halted_insufficient_validators,
            quorum: quorum_display as u8,
            expected_proposer: ValidatorSet::proposer(self.height, self.round),
        }
    }

    /// Called periodically (~2s) from the node main loop.
    pub fn periodic_tick(&mut self) -> Vec<ConsensusEvent> {
        self.refresh_halt_state();
        if self.halted_insufficient_validators {
            return Vec::new();
        }

        if self.step == ConsensusStep::Propose && self.proposal.is_some() {
            self.step = ConsensusStep::Prevote;
        }

        self.round_waiting_ticks = self.round_waiting_ticks.saturating_add(1);

        if self.step == ConsensusStep::Propose && self.proposal.is_none() {
            let proposer = ValidatorSet::proposer(self.height, self.round);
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
            let events = self.ensure_own_precommit();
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
    fn timeout_prevote(&mut self) -> Vec<ConsensusEvent> {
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
        if my_prevote != Some(nil) {
            return self.cast_prevote();
        }

        if self.nil_prevote_quorum() >= quorum {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit(nil);
        }

        Vec::new()
    }

    /// Advance round when precommits cannot reach quorum (e.g. proposer died).
    fn timeout_precommit(&mut self) -> Vec<ConsensusEvent> {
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
            let next = self.round + 1;
            if next < VALIDATOR_COUNT as u32 * 10 {
                return self.enter_round(next);
            }
            return Vec::new();
        }

        if !self.precommits.contains_key(&self.validator) {
            return self.ensure_own_precommit();
        }

        Vec::new()
    }

    /// Catch up to a higher round observed on peers (same live height).
    pub fn sync_to_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        if round > self.round {
            self.enter_round(round)
        } else {
            Vec::new()
        }
    }

    /// Reset live round to match peers (clears votes; used when validators desync).
    pub fn reset_to_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        if round != self.round {
            self.enter_round(round)
        } else {
            Vec::new()
        }
    }

    /// True when this validator should be actively proposing for the current round.
    pub fn is_current_proposer(&self) -> bool {
        ValidatorSet::proposer(self.height, self.round) == self.validator
    }

    fn nil_prevote_quorum(&self) -> usize {
        self.prevotes
            .values()
            .filter(|v| v.block_hash == [0u8; 32] && self.is_participating(v.validator))
            .count()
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

    /// Mark a validator unreachable; purge its votes so dead peers cannot fake quorum.
    pub fn mark_validator_absent(&mut self, id: ValidatorId) -> Vec<ConsensusEvent> {
        if !self.absent_validators.insert(id) {
            return Vec::new();
        }
        self.prevotes.remove(&id);
        self.precommits.remove(&id);
        self.refresh_halt_state();
        if ValidatorSet::proposer(self.height, self.round) == id {
            return self.enter_round(self.round + 1);
        }
        Vec::new()
    }

    pub fn mark_validator_present(&mut self, id: ValidatorId) -> Vec<ConsensusEvent> {
        let was_halted = self.halted_insufficient_validators;
        if !self.absent_validators.remove(&id) {
            self.refresh_halt_state();
            return Vec::new();
        }
        self.refresh_halt_state();
        if was_halted && !self.halted_insufficient_validators {
            // Phase-1 recovery policy: resume automatically once validator floor
            // is restored, restarting from the next live height.
            return self.start_height(self.finalized_height + 1);
        }
        Vec::new()
    }

    fn participating_count(&self) -> usize {
        (0..VALIDATOR_COUNT as u8)
            .filter(|&id| self.is_participating(id))
            .count()
    }

    fn min_active_floor(&self) -> usize {
        min_active_validator_floor(VALIDATOR_COUNT)
    }

    fn has_min_active_validators(&self) -> bool {
        self.participating_count() >= self.min_active_floor()
    }

    fn effective_quorum(&self) -> usize {
        if !self.has_min_active_validators() {
            return usize::MAX / 2;
        }
        let n = self.participating_count();
        if n == 0 {
            return QUORUM;
        }
        ((2 * n) / 3 + 1).min(n)
    }

    fn is_participating(&self, id: ValidatorId) -> bool {
        if self.absent_validators.contains(&id) {
            return false;
        }
        self.state.validator_active(id).unwrap_or(false)
    }

    fn refresh_halt_state(&mut self) {
        let active = self.participating_count();
        let floor = self.min_active_floor();
        let should_halt = active < floor;
        if should_halt != self.halted_insufficient_validators {
            self.halted_insufficient_validators = should_halt;
            if should_halt {
                eprintln!(
                    "CONSENSUS HALT: insufficient validators (active={active}, floor={floor})"
                );
            } else {
                eprintln!(
                    "CONSENSUS RESUME: validator floor restored (active={active}, floor={floor})"
                );
            }
        }
    }

    fn propose_grace_ticks(&self) -> u32 {
        if self.mempool.is_empty() {
            PROPOSE_GRACE_TICKS
        } else {
            MEMPOOL_PROPOSE_GRACE_TICKS
        }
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
        self.persist_finalized(block);
        Ok(())
    }

    /// Catch up and rejoin live consensus at the next height.
    pub fn catch_up_block(&mut self, block: Block) -> Vec<ConsensusEvent> {
        if self.apply_catch_up_block(&block).is_err() {
            return Vec::new();
        }
        if self.height <= self.finalized_height {
            return self.start_height(self.finalized_height + 1);
        }
        Vec::new()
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

    fn enter_round(&mut self, round: u32) -> Vec<ConsensusEvent> {
        self.round = round;
        self.step = ConsensusStep::Propose;
        self.proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.signed_prevotes.clear();
        self.signed_precommits.clear();
        self.round_waiting_ticks = 0;

        let proposer = ValidatorSet::proposer(self.height, self.round);
        if !self.is_participating(proposer) {
            let next = self.round + 1;
            if next < VALIDATOR_COUNT as u32 * 10 {
                return self.enter_round(next);
            }
        }

        let mut events = vec![ConsensusEvent::EnterRound {
            height: self.height,
            round: self.round,
        }];

        if proposer == self.validator {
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
            &block.proposal_hash(),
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

        let take = self.pending_evidence.len().min(MAX_EVIDENCE_PER_BLOCK);
        let evidence: Vec<_> = self.pending_evidence.drain(..take).collect();

        let mut block = Block {
            header: qubit_core::block::BlockHeader {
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

    fn handle_proposal(&mut self, proposal: SignedProposal) -> Vec<ConsensusEvent> {
        if proposal.height != self.height {
            return Vec::new();
        }
        if proposal.round > self.round {
            let mut events = self.enter_round(proposal.round);
            events.extend(self.handle_proposal(proposal));
            return events;
        }
        if proposal.round < self.round {
            return Vec::new();
        }
        if ValidatorSet::proposer(proposal.height, proposal.round) != proposal.proposer {
            return Vec::new();
        }
        if !self.is_participating(proposal.proposer) {
            return Vec::new();
        }
        if !proposal.verify() {
            return Vec::new();
        }
        if proposal.block.header.prev_hash != self.last_finalized_hash {
            return Vec::new();
        }
        if proposal.block.evidence.len() > MAX_EVIDENCE_PER_BLOCK {
            return Vec::new();
        }
        for evidence in &proposal.block.evidence {
            if evidence.verify().is_err() {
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
            let hash = self
                .proposal
                .as_ref()
                .map(|b| b.proposal_hash())
                .unwrap_or([0u8; 32]);
            let my_vote = self.prevotes.get(&self.validator).map(|v| v.block_hash);
            if my_vote != Some(hash) {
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
            if my_pc != Some(hash) {
                return self.cast_precommit(hash);
            }
            return self.try_commit();
        }
        Vec::new()
    }

    fn cast_prevote(&mut self) -> Vec<ConsensusEvent> {
        self.round_waiting_ticks = 0;
        let block_hash = self
            .proposal
            .as_ref()
            .map(|b| b.proposal_hash())
            .unwrap_or([0u8; 32]);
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

    fn cast_precommit(&mut self, block_hash: [u8; 32]) -> Vec<ConsensusEvent> {
        self.round_waiting_ticks = 0;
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

    fn sign_vote(&self, vote: &Vote) -> SignedVote {
        SignedVote {
            vote: vote.clone(),
            signature: signing::sign_vote(vote, &self.signing_key),
        }
    }

    fn handle_vote(&mut self, signed: SignedVote) -> Vec<ConsensusEvent> {
        if signed.vote.height != self.height {
            return Vec::new();
        }
        if signed.vote.round > self.round {
            let mut events = self.enter_round(signed.vote.round);
            events.extend(self.handle_vote(signed));
            return events;
        }
        if signed.vote.round < self.round {
            return Vec::new();
        }
        if !ValidatorSet::is_valid(signed.vote.validator) {
            return Vec::new();
        }
        if !self.is_participating(signed.vote.validator) {
            return Vec::new();
        }
        if !signing::verify_vote(&signed.vote, &signed.signature) {
            return Vec::new();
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
                events.extend(self.ensure_own_precommit());
                events
            }
        }
    }

    /// Cast our precommit when peers moved us to Precommit before we voted.
    fn ensure_own_precommit(&mut self) -> Vec<ConsensusEvent> {
        if self.precommits.contains_key(&self.validator) {
            return Vec::new();
        }
        let quorum = self.effective_quorum();
        let nil = [0u8; 32];

        if let Some(block) = &self.proposal {
            let hash = block.proposal_hash();
            let my_pv = self.prevotes.get(&self.validator).map(|v| v.block_hash);
            if my_pv == Some(hash) || self.prevote_quorum_for(hash) >= quorum {
                self.step = ConsensusStep::Precommit;
                return self.cast_precommit(hash);
            }
        }

        let my_pv = self.prevotes.get(&self.validator).map(|v| v.block_hash);
        if my_pv == Some(nil) || self.nil_prevote_quorum() >= quorum {
            self.step = ConsensusStep::Precommit;
            return self.cast_precommit(nil);
        }

        Vec::new()
    }

    fn queue_equivocation_evidence(&mut self, vote_a: SignedVote, vote_b: SignedVote) {
        let evidence = EquivocationEvidence { vote_a, vote_b };
        if evidence.verify().is_err() {
            return;
        }
        let hash = evidence.evidence_hash();
        if !self.pending_evidence_hashes.insert(hash) {
            return;
        }
        self.pending_evidence.push(evidence);
    }

    fn record_prevote(&mut self, signed: SignedVote) {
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

    fn record_precommit(&mut self, signed: SignedVote) {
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
    /// validator-id order for deterministic byte output. Only the round proposer
    /// calls this (it alone assembles and broadcasts the canonical block).
    fn build_commit_certificate(&self, proposal_hash: [u8; 32]) -> (u8, Vec<SignedVote>) {
        let mut mask = 0u8;
        let mut certificate = Vec::new();
        for vid in 0..VALIDATOR_COUNT as u8 {
            if let Some(signed) = self.signed_precommits.get(&vid) {
                if signed.vote.block_hash == proposal_hash && self.is_participating(vid) {
                    mask |= 1 << vid;
                    certificate.push(signed.clone());
                }
            }
        }
        (mask, certificate)
    }

    fn prevote_quorum_for(&self, hash: [u8; 32]) -> usize {
        self.prevotes
            .values()
            .filter(|v| v.block_hash == hash && self.is_participating(v.validator))
            .count()
    }

    /// True if +2/3 prevotes for `hash` are still achievable given current votes.
    fn block_prevote_can_still_reach_quorum(&self, hash: [u8; 32]) -> bool {
        let quorum = self.effective_quorum();
        let have = self.prevote_quorum_for(hash);
        if have >= quorum {
            return false;
        }
        let voted = self
            .prevotes
            .keys()
            .filter(|id| self.is_participating(**id))
            .count();
        let remaining = self.participating_count().saturating_sub(voted);
        have + remaining >= quorum
    }

    fn block_precommit_can_still_reach_quorum(&self, hash: [u8; 32]) -> bool {
        let quorum = self.effective_quorum();
        let have = self.precommit_quorum_for(hash);
        if have >= quorum {
            return false;
        }
        let voted = self
            .precommits
            .keys()
            .filter(|id| self.is_participating(**id))
            .count();
        let remaining = self.participating_count().saturating_sub(voted);
        have + remaining >= quorum
    }

    fn precommit_quorum_for(&self, hash: [u8; 32]) -> usize {
        self.precommits
            .values()
            .filter(|v| v.block_hash == hash && self.is_participating(v.validator))
            .count()
    }

    fn try_precommit(&mut self) -> Vec<ConsensusEvent> {
        let quorum = self.effective_quorum();
        if self.step != ConsensusStep::Prevote {
            return Vec::new();
        }

        let proposal_hash = self.proposal.as_ref().map(|b| b.proposal_hash());
        if let Some(hash) = proposal_hash {
            if self.prevote_quorum_for(hash) >= quorum {
                self.valid_block_hash = Some(hash);
                self.locked_round = Some(self.round);
                self.locked_block_hash = Some(hash);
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

    fn try_commit(&mut self) -> Vec<ConsensusEvent> {
        self.refresh_halt_state();
        if self.halted_insufficient_validators {
            return Vec::new();
        }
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
                        let proposer = ValidatorSet::proposer(self.height, self.round);
                        if self.validator != proposer {
                            // Only the proposer assembles canonical finalize metadata
                            // (commit_participants) and broadcasts the exact block.
                            return Vec::new();
                        }
                        return self.finalize(block);
                    }
                }
            }
        }

        if self.precommit_quorum_for([0u8; 32]) >= quorum {
            let next = self.round + 1;
            if next < VALIDATOR_COUNT as u32 * 10 {
                return self.enter_round(next);
            }
        }

        Vec::new()
    }

    fn finalize(&mut self, mut block: Block) -> Vec<ConsensusEvent> {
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
            return Vec::new();
        }
        if block.header.prev_hash != self.last_finalized_hash {
            return Vec::new();
        }
        if let Some(local) = &self.proposal {
            if local.proposal_hash() != block.proposal_hash() {
                return Vec::new();
            }
        }
        self.commit_finalized_block(block)
    }

    fn commit_finalized_block(&mut self, block: Block) -> Vec<ConsensusEvent> {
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

        // Persist BEFORE advancing: start_height may drain pending_evidence into
        // this proposer's next proposal, so the snapshot must be taken while the
        // finalized state (including queued evidence) is still intact.
        self.persist_finalized(&block);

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

    fn dispatch_events(engines: &mut [ConsensusEngine], events: Vec<ConsensusEvent>) {
        for event in events {
            match event {
                ConsensusEvent::Broadcast(msg) => {
                    for e in engines.iter_mut() {
                        e.handle_message(msg.clone());
                    }
                }
                ConsensusEvent::Finalized { block, .. } => {
                    for e in engines.iter_mut() {
                        e.apply_external_finalized_block(block.clone());
                    }
                }
                ConsensusEvent::EnterRound { .. } => {}
            }
        }
    }

    fn collect_all_events(events: Vec<ConsensusEvent>) -> (Vec<ConsensusMessage>, Vec<ConsensusEvent>) {
        let mut broadcasts = Vec::new();
        let mut rest = Vec::new();
        for e in events {
            match e {
                ConsensusEvent::Broadcast(m) => broadcasts.push(m),
                other => rest.push(other),
            }
        }
        (broadcasts, rest)
    }

    fn run_consensus_until<F>(engines: &mut [ConsensusEngine], mut done: F)
    where
        F: FnMut(&[ConsensusEngine]) -> bool,
    {
        consensus_until(engines, true, 200, &mut done);
    }

    fn continue_consensus_until<F>(engines: &mut [ConsensusEngine], mut done: F)
    where
        F: FnMut(&[ConsensusEngine]) -> bool,
    {
        consensus_until(engines, false, 1000, &mut done);
    }

    fn consensus_until<F>(
        engines: &mut [ConsensusEngine],
        start_height: bool,
        max_steps: usize,
        done: &mut F,
    ) where
        F: FnMut(&[ConsensusEngine]) -> bool,
    {
        let mut pending = Vec::new();
        if start_height {
            let mut side_effects = Vec::new();
            for e in engines.iter_mut() {
                let events = e.start_height(1);
                let (broadcasts, rest) = collect_all_events(events);
                pending.extend(broadcasts);
                side_effects.extend(rest);
            }
            dispatch_events(engines, side_effects);
        }

        for step in 0..max_steps {
            if done(engines) {
                return;
            }
            if pending.is_empty() {
                let mut side_effects = Vec::new();
                for e in engines.iter_mut() {
                    for _ in 0..super::PROPOSE_GRACE_TICKS {
                        let events = e.periodic_tick();
                        let (broadcasts, rest) = collect_all_events(events);
                        pending.extend(broadcasts);
                        side_effects.extend(rest);
                    }
                }
                dispatch_events(engines, side_effects);
            }
            let mut next = Vec::new();
            let mut side_effects = Vec::new();
            for msg in std::mem::take(&mut pending) {
                for e in engines.iter_mut() {
                    let events = e.handle_message(msg.clone());
                    let (broadcasts, rest) = collect_all_events(events);
                    next.extend(broadcasts);
                    side_effects.extend(rest);
                }
            }
            dispatch_events(engines, side_effects);
            pending = next;
            if pending.is_empty() && step % 5 == 4 {
                let mut side_effects = Vec::new();
                for e in engines.iter_mut() {
                    for _ in 0..super::PROPOSE_GRACE_TICKS {
                        let events = e.periodic_tick();
                        let (broadcasts, rest) = collect_all_events(events);
                        pending.extend(broadcasts);
                        side_effects.extend(rest);
                    }
                }
                dispatch_events(engines, side_effects);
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
    fn min_active_floor_calculation_cases() {
        let floor = min_active_validator_floor(4);
        assert_eq!(floor, 3, "4-validator floor should be ceil(8/3)=3");

        // One below floor.
        assert!(2 < floor);
        // Exactly at floor.
        assert_eq!(3, floor);
        // One above floor.
        assert!(4 > floor);
    }

    #[test]
    fn validator_catches_up_to_higher_round() {
        let (state, genesis) = dev_genesis();
        let mut lagging = ConsensusEngine::with_genesis(0, state.clone(), &genesis);
        let mut ahead = ConsensusEngine::with_genesis(1, state, &genesis);

        lagging.start_height(1);
        ahead.start_height(1);
        ahead.enter_round(3);

        assert_eq!(lagging.round(), 0);
        assert_eq!(ahead.round(), 3);

        let vote = ahead
            .cast_prevote()
            .into_iter()
            .find_map(|e| match e {
                ConsensusEvent::Broadcast(ConsensusMessage::Vote(v)) => Some(v),
                _ => None,
            })
            .expect("ahead should broadcast prevote");

        lagging.handle_message(ConsensusMessage::Vote(vote));
        assert_eq!(lagging.round(), 3, "lagging validator should jump to peer round");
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

    /// In-process regression for absent-validator transfer; full coverage is in
    /// `qubit-node` integration test `validator_failure`.
    #[test]
    #[ignore = "covered by validator_failure e2e; in-process harness desyncs on mark absent"]
    fn four_validators_finalize_after_one_marked_absent() {
        let (state, genesis) = dev_genesis();
        let mut engines: Vec<_> = (0..3)
            .map(|v| ConsensusEngine::with_genesis(v, state.clone(), &genesis))
            .collect();

        for e in engines.iter_mut() {
            e.mark_validator_absent(3);
        }

        run_consensus_until(&mut engines, |engines| {
            engines.iter().all(|e| e.finalized_height() >= 3)
        });

        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx_body = Transaction {
            sender: sender.public.0,
            recipient,
            value: 50,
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

        continue_consensus_until(&mut engines, |engines| {
            let recipient = Address::from_public_key(&dev_keypair(1).public.0);
            engines.iter().filter(|e| {
                e.state()
                    .account(&recipient)
                    .map(|a| a.balance == DEV_GENESIS_BALANCE + 50)
                    .unwrap_or(false)
            }).count() >= 3
        });

        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let finalized = engines
            .iter()
            .filter(|e| {
                e.state()
                    .account(&recipient)
                    .map(|a| a.balance == DEV_GENESIS_BALANCE + 50)
                    .unwrap_or(false)
            })
            .count();
        assert!(
            finalized >= 3,
            "expected 3 live validators to finalize transfer after v3 absent, got {finalized}"
        );
    }

    #[test]
    fn partial_block_prevotes_do_not_deadlock_timeout() {
        let (state, genesis) = dev_genesis();
        let mut proposer = ConsensusEngine::with_genesis(1, state.clone(), &genesis);
        let mut voter0 = ConsensusEngine::with_genesis(0, state.clone(), &genesis);
        let mut voter2 = ConsensusEngine::with_genesis(2, state, &genesis);

        for e in [&mut voter0, &mut voter2] {
            e.mark_validator_absent(3);
            e.start_height(5);
        }
        proposer.mark_validator_absent(3);
        let pending = collect_broadcasts(proposer.start_height(5));
        let proposal_msg = pending
            .into_iter()
            .find(|m| matches!(m, ConsensusMessage::Proposal(_)))
            .expect("proposer broadcasts proposal");

        proposer.handle_message(proposal_msg.clone());
        voter0.handle_message(proposal_msg.clone());
        // voter2 never sees the proposal

        for _ in 0..super::PROPOSE_GRACE_TICKS {
            let _ = voter0.periodic_tick();
            let _ = voter2.periodic_tick();
            let _ = proposer.periodic_tick();
        }

        let events = voter2.periodic_tick();
        assert!(
            !events.is_empty() || voter2.prevotes.get(&2).map(|v| v.block_hash) == Some([0u8; 32]),
            "voter without proposal should nil-vote after timeout, not deadlock"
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
        assert!(!signing::verify_vote(&forged.vote, &forged.signature));

        engine.handle_message(ConsensusMessage::Vote(forged));
        assert_eq!(engine.prevote_count(), 0);
    }

    #[test]
    fn equivocation_queues_evidence_and_slashes_only_in_block() {
        use qubit_core::DEV_TESTNET_BOND_AMOUNT;

        let (state, genesis) = dev_genesis();
        let mut engine = ConsensusEngine::with_genesis(1, state, &genesis);
        engine.start_height(1);

        let equiv = 2u8;
        let other = 0u8;
        let h_a = [1u8; 32];
        let h_b = [2u8; 32];

        let vote_a = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: h_a,
            validator: equiv,
        };
        let sig_a = signing::sign_vote(&vote_a, &keys::validator_keypair(equiv));
        engine.handle_message(ConsensusMessage::Vote(SignedVote {
            vote: vote_a,
            signature: sig_a,
        }));

        let vote_b = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: h_b,
            validator: equiv,
        };
        let sig_b = signing::sign_vote(&vote_b, &keys::validator_keypair(equiv));
        engine.handle_message(ConsensusMessage::Vote(SignedVote {
            vote: vote_b,
            signature: sig_b,
        }));

        assert_eq!(
            engine.state().validator_bonded_stake(equiv).unwrap(),
            DEV_TESTNET_BOND_AMOUNT,
            "local observation must not slash bonds"
        );

        let mut block = engine.build_proposal_block().expect("proposal with evidence");
        assert_eq!(block.evidence.len(), 1);
        // Attach a valid commit certificate (all four validators precommit for
        // this proposal). `equiv` is still active at cert-verification time.
        let proposal_hash = block.proposal_hash();
        let mut mask = 0u8;
        let mut cert = Vec::new();
        for vid in 0u8..VALIDATOR_COUNT as u8 {
            let precommit = Vote {
                vote_type: VoteType::Precommit,
                height: block.header.height,
                round: 0,
                block_hash: proposal_hash,
                validator: vid,
            };
            let sig = signing::sign_vote(&precommit, &keys::validator_keypair(vid));
            cert.push(SignedVote {
                vote: precommit,
                signature: sig,
            });
            mask |= 1 << vid;
        }
        block.commit_participants = mask;
        block.commit_precommits = cert;
        engine.state_mut().apply_block(&block).unwrap();

        assert_eq!(engine.state().validator_bonded_stake(equiv).unwrap(), 0);
        assert_eq!(
            engine.state().validator_bonded_stake(other).unwrap(),
            DEV_TESTNET_BOND_AMOUNT
        );
    }

    /// Build an honest height-1 finalized block with a full valid certificate.
    fn honest_finalized_block(state: &StateMachine, genesis: &Block) -> Block {
        let mut block = Block {
            header: qubit_core::block::BlockHeader {
                height: 1,
                prev_hash: genesis.hash(),
                state_root: [0u8; 32],
                proposer: ValidatorSet::proposer(1, 0),
                timestamp: 1,
            },
            transactions: Vec::new(),
            evidence: Vec::new(),
            commit_participants: 0,
            commit_precommits: Vec::new(),
        };
        block.header.state_root = state.preview_state_root_after_proposal(&block).unwrap();
        let proposal_hash = block.proposal_hash();
        let mut mask = 0u8;
        let mut cert = Vec::new();
        for vid in 0u8..VALIDATOR_COUNT as u8 {
            let precommit = Vote {
                vote_type: VoteType::Precommit,
                height: 1,
                round: 0,
                block_hash: proposal_hash,
                validator: vid,
            };
            let sig = signing::sign_vote(&precommit, &keys::validator_keypair(vid));
            cert.push(SignedVote {
                vote: precommit,
                signature: sig,
            });
            mask |= 1 << vid;
        }
        block.commit_participants = mask;
        block.commit_precommits = cert;
        block
    }

    #[test]
    fn follower_accepts_honest_finalized_block() {
        let (state, genesis) = dev_genesis();
        let block = honest_finalized_block(&state, &genesis);

        let mut follower = ConsensusEngine::with_genesis(3, state, &genesis);
        follower.start_height(1);
        follower.apply_external_finalized_block(block);
        assert_eq!(follower.finalized_height(), 1);
    }

    #[test]
    fn follower_rejects_byzantine_forged_commit_participants() {
        let (state, genesis) = dev_genesis();
        let honest = honest_finalized_block(&state, &genesis);

        // Byzantine proposer clears validator 0's participation bit (framing it
        // for downtime) while the certificate still proves 0 precommitted.
        let mut forged = honest.clone();
        forged.commit_participants &= !(1 << 0);

        let mut follower = ConsensusEngine::with_genesis(3, state.clone(), &genesis);
        follower.start_height(1);
        let events = follower.apply_external_finalized_block(forged);
        assert!(events.is_empty(), "forged block must be rejected");
        assert_eq!(
            follower.finalized_height(),
            0,
            "follower must not advance on a forged commit_participants claim"
        );

        // Byzantine proposer marks a validator present without a precommit.
        let mut inflated = honest.clone();
        inflated.commit_precommits.retain(|v| v.vote.validator != 0);
        // bit 0 stays set in commit_participants -> certificate no longer backs it
        let mut follower2 = ConsensusEngine::with_genesis(3, state, &genesis);
        follower2.start_height(1);
        let events = follower2.apply_external_finalized_block(inflated);
        assert!(events.is_empty(), "unbacked participation claim must be rejected");
        assert_eq!(follower2.finalized_height(), 0);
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

        let proposal_hash = observer.proposal.as_ref().unwrap().proposal_hash();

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
