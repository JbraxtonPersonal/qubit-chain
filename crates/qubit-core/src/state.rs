use std::collections::{BTreeMap, HashSet};

use qubit_crypto::hash256;

use crate::account::{Account, Address, Amount};
use crate::active_set::ActiveSet;
use crate::bitmap::ValidatorBitmap;
use crate::block::Block;
use crate::codec::Encode;
use crate::consensus_signing::verify_signed_vote;
use crate::consensus_vote::VoteType;
use crate::error::CoreError;
use crate::evidence::{EquivocationEvidence, MAX_EVIDENCE_PER_BLOCK};
use crate::protocol::{ProtocolSchedule, STAKING_VERSION};
use crate::registry::{Registry, StakingError, StakingParams};
use crate::transaction::{SignedTransaction, TxBody};
use crate::validator::{
    ValidatorId, DEV_DOWNTIME_WINDOW_BLOCKS, DEV_TESTNET_MIN_ACTIVE_STAKE,
    DEV_TESTNET_SLASH_DOWNTIME_PCT_BPS, DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS,
};
use crate::validator_set::ValidatorSetKeys;

mod epoch;
mod restore;
mod snapshot;
mod views;
pub use epoch::ACTIVE_SET_HISTORY;
pub use snapshot::StateSnapshot;

#[cfg(test)]
mod activation_tests;
#[cfg(test)]
mod epoch_tests;
#[cfg(test)]
mod fee_tests;
#[cfg(test)]
mod property_tests;
#[cfg(test)]
mod reward_tests;
#[cfg(test)]
mod slashing_tests;
#[cfg(test)]
mod staking_tests;
#[cfg(test)]
mod vesting_tests;
#[cfg(test)]
mod view_tests;

/// `bps` basis points (hundredths of a percent) of `amount`, rounded down.
/// Split into whole and remainder parts so it cannot overflow, whatever the
/// amount.
fn basis_points_of(amount: Amount, bps: u64) -> Amount {
    let bps = Amount::from(bps);
    (amount / 10_000) * bps + (amount % 10_000) * bps / 10_000
}

/// Network name of the built-in development network.
pub const DEV_NETWORK: &str = "qubit-devnet";

/// Identity of a network, bound into every signature so nothing signed for one
/// network works on another. Computed once at genesis from the network name and
/// the genesis validators, then stored in the state snapshot; it never changes
/// afterwards, even when validators join or leave.
fn derive_chain_id(network: &str, validator_set: &ValidatorSetKeys) -> [u8; 32] {
    let mut buf = b"qubit-chain-id/v2".to_vec();
    (network.len() as u32).encode(&mut buf);
    buf.extend_from_slice(network.as_bytes());
    (validator_set.len() as u32).encode(&mut buf);
    for id in 0..validator_set.len() {
        buf.extend_from_slice(&validator_set.dsa(id as ValidatorId).0);
    }
    hash256(&buf)
}

/// Where a transaction is being run: the height of the block that would carry
/// it and the protocol version that block must have. Rules that depend on the
/// version, and the release height of withdrawn stake, need both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxContext {
    pub height: u64,
    pub protocol_version: u32,
    /// Where tips go: the account of the validator that proposed the block.
    /// Applying a block always sets it. A context without one (checking a
    /// transaction for the mempool, or building a proposal) has no one to pay,
    /// so the tip is simply not credited there.
    pub proposer: Option<Address>,
}

/// Applies validated transactions and deterministic slashing rules to state.
#[derive(Clone, Debug)]
pub struct StateMachine {
    validator_set: ValidatorSetKeys,
    /// Network identity bound into every transaction signature.
    chain_id: [u8; 32],
    /// Which rule set applies at which height.
    protocol: ProtocolSchedule,
    accounts: BTreeMap<Address, Account>,
    /// Bonded stake per validator, indexed by id.
    validator_bonds: Vec<Amount>,
    applied_evidence_hashes: HashSet<[u8; 32]>,
    /// Consecutive finalized blocks without a commit participation bit per validator.
    consecutive_absent_blocks: Vec<u32>,
    /// Every key that has bonded stake, whether or not it is in the active set.
    registry: Registry,
    /// The active sets in force, oldest first (see `ACTIVE_SET_HISTORY`).
    active_sets: Vec<ActiveSet>,
    /// Staking numbers of the rule set. Not state: every node of a network runs
    /// the same ones, and changing them takes a new protocol version.
    staking: StakingParams,
    /// What each transaction burns in the block being built. Zero until
    /// staking starts, then follows demand but never falls below the flat
    /// minimum.
    base_fee: Amount,
    /// Locked allocations from genesis, unlocking on their schedules.
    grants: Vec<crate::vesting::Grant>,
}

impl StateMachine {
    /// A state for the built-in development network.
    pub fn new(validator_set: ValidatorSetKeys) -> Self {
        Self::new_for_network(DEV_NETWORK, validator_set)
    }

    /// A fresh state for the named network. The id is computed once, here, from
    /// the network name and the genesis validators, and is stored in every
    /// snapshot after that. Two networks that happen to share validator keys
    /// still get different ids as long as their names differ.
    pub fn new_for_network(network: &str, validator_set: ValidatorSetKeys) -> Self {
        let count = validator_set.len();
        Self {
            chain_id: derive_chain_id(network, &validator_set),
            protocol: ProtocolSchedule::default(),
            validator_set,
            accounts: BTreeMap::new(),
            validator_bonds: vec![0; count],
            applied_evidence_hashes: HashSet::new(),
            consecutive_absent_blocks: vec![0; count],
            registry: Registry::new(),
            active_sets: Vec::new(),
            staking: StakingParams::default(),
            base_fee: 0,
            grants: Vec::new(),
        }
    }

    /// How many validators the chain has.
    pub fn validator_count(&self) -> usize {
        self.validator_set.len()
    }

    /// Whether `id` names a validator of this chain.
    pub fn is_validator(&self, id: ValidatorId) -> bool {
        self.validator_set.contains(id)
    }

    /// Replace the network identity. Only for building genesis, where the id
    /// must commit to things the state machine does not know yet when it is
    /// created (owners, the schedule, the staking numbers).
    pub(crate) fn with_chain_id(mut self, chain_id: [u8; 32]) -> Self {
        self.chain_id = chain_id;
        self
    }

    /// Use a different activation schedule (tests, or a network that ships a
    /// rule change).
    pub fn with_protocol_schedule(mut self, protocol: ProtocolSchedule) -> Self {
        self.protocol = protocol;
        self
    }

    /// Start the chain with locked allocations. Only for building genesis:
    /// the grants then unlock on their own schedules, and nothing can add one
    /// later.
    pub fn with_grants(mut self, grants: Vec<crate::vesting::Grant>) -> Result<Self, CoreError> {
        for g in &grants {
            g.validate()?;
        }
        self.grants = grants;
        // The supply, grants included, must fit.
        self.total_supply().ok_or(CoreError::Overflow)?;
        Ok(self)
    }

    /// Start the chain with validators whose stake votes from the first block
    /// but cannot be withdrawn until its lock lifts. Only for building genesis.
    pub fn with_locked_validators(
        mut self,
        validators: &[crate::vesting::LockedValidator],
    ) -> Result<Self, CoreError> {
        for v in validators {
            self.registry
                .bond_locked(&v.key, &v.kem_key, v.amount, v.vest)?;
        }
        self.total_supply().ok_or(CoreError::Overflow)?;
        Ok(self)
    }

    /// Seat validators with ordinary bonded stake at genesis. Only for building
    /// genesis. The amounts are chosen by the launch rules, so no minimum is
    /// checked here.
    pub fn with_genesis_stakes(
        mut self,
        stakes: &[crate::allocation::GenesisStake],
    ) -> Result<Self, CoreError> {
        for stake in stakes {
            self.registry
                .bond(&stake.key, &stake.kem_key, stake.amount, 0)?;
        }
        self.total_supply().ok_or(CoreError::Overflow)?;
        Ok(self)
    }

    /// The staking numbers this chain runs on.
    pub fn staking_params(&self) -> &StakingParams {
        &self.staking
    }

    /// Run the end-of-block staking work for `height`, for tests of rules that
    /// span several blocks without building the blocks.
    #[cfg(test)]
    pub fn settle_staking_for_test(&mut self, height: u64, version: u32) {
        self.settle_staking(height, version).unwrap();
    }

    /// The locked allocations and how much of each has been released.
    pub fn grants(&self) -> &[crate::vesting::Grant] {
        &self.grants
    }

    /// Use other staking numbers (tests, or a network with its own).
    pub fn with_staking_params(mut self, staking: StakingParams) -> Self {
        self.staking = staking;
        self
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Where a transaction in the block at `height` runs.
    pub fn tx_context(&self, height: u64) -> TxContext {
        TxContext {
            height,
            protocol_version: self.protocol.version_at(height),
            proposer: None,
        }
    }

    /// Whether `evidence` is well formed for a block at `height`, by the rules
    /// of the protocol version in force there. It does not say whether
    /// anything will be punished; that depends on the registry when the block
    /// is applied.
    pub fn check_evidence(
        &self,
        evidence: &EquivocationEvidence,
        height: u64,
    ) -> Result<(), CoreError> {
        if self.protocol.version_at(height) >= STAKING_VERSION {
            evidence.verify_signer(&self.chain_id)
        } else {
            evidence.verify(&self.chain_id, &self.validator_set)
        }
    }

    /// Every coin in existence: account balances, the genesis validators'
    /// bonds, and everything locked in the registry. `None` if the sum does
    /// not fit, which a valid state never produces.
    ///
    /// Once the open set has started, the genesis bonds live in the registry.
    /// The old list is kept as a record, because the last block before the
    /// switch is still certified against it, but it is no longer counted.
    pub fn total_supply(&self) -> Option<Amount> {
        let accounts = self
            .accounts
            .values()
            .try_fold(0 as Amount, |acc, a| acc.checked_add(a.balance))?;
        let bonds = if self.active_sets.is_empty() {
            self.validator_bonds
                .iter()
                .try_fold(accounts, |acc, b| acc.checked_add(*b))?
        } else {
            accounts
        };
        let locked_grants = self
            .grants
            .iter()
            .try_fold(0 as Amount, |acc, g| acc.checked_add(g.locked()))?;
        bonds
            .checked_add(self.registry.total_locked()?)?
            .checked_add(locked_grants)
    }

    /// The smallest stake a new validator may register with right now.
    pub fn min_bond(&self) -> Result<Amount, CoreError> {
        let supply = self.total_supply().ok_or(CoreError::Overflow)?;
        Ok(self.staking.min_bond(supply))
    }

    /// Protocol version blocks at `height` must carry.
    pub fn protocol_version_at(&self, height: u64) -> u32 {
        self.protocol.version_at(height)
    }

    /// Whether this build implements the rules in force at `height`.
    pub fn supports_height(&self, height: u64) -> bool {
        self.protocol.is_supported_at(height)
    }

    /// The id wallets must sign transactions for.
    pub fn chain_id(&self) -> &[u8; 32] {
        &self.chain_id
    }

    pub fn validator_set(&self) -> &ValidatorSetKeys {
        &self.validator_set
    }

    /// Whether this evidence was already applied (and so must not be proposed again).
    pub fn evidence_applied(&self, hash: &[u8; 32]) -> bool {
        self.applied_evidence_hashes.contains(hash)
    }

    pub fn account(&self, id: &Address) -> Option<&Account> {
        self.accounts.get(id)
    }

    pub fn accounts(&self) -> &BTreeMap<Address, Account> {
        &self.accounts
    }

    pub fn insert_account(&mut self, addr: Address, account: Account) {
        self.accounts.insert(addr, account);
    }

    /// Simulate applying a proposed block for state_root checks.
    ///
    /// At proposal time the block's own finality certificate does not exist yet,
    /// so this clears it and skips its verification. The resulting state_root is
    /// well-defined because everything the state depends on is already in the
    /// proposal: downtime accounting uses `last_commit_precommits`, which the
    /// proposer chose and which is verified here like on any other path.
    pub fn preview_state_root_after_proposal(&self, block: &Block) -> Result<[u8; 32], CoreError> {
        let mut sim = self.clone();
        let mut preview = block.clone();
        preview.commit_participants = ValidatorBitmap::default();
        preview.commit_precommits = Vec::new();
        sim.apply_block_contents(&preview, false)?;
        Ok(sim.state_root())
    }

    /// Apply a finalized block, or change nothing.
    ///
    /// The block is applied to a copy and the copy replaces the live state only
    /// once every check has passed, including the state root. Applying in
    /// place left earlier transfers and slashes behind whenever a later step,
    /// or the final root comparison, failed, so a rejected block could still
    /// change balances and make this node disagree with every other node.
    pub fn apply_block(&mut self, block: &Block) -> Result<(), CoreError> {
        let mut staged = self.clone();
        staged.apply_block_contents(block, true)?;
        let got = staged.state_root();
        if block.header.state_root != got {
            return Err(CoreError::InvalidStateRoot {
                expected: block.header.state_root,
                got,
            });
        }
        *self = staged;
        Ok(())
    }

    fn apply_block_contents(&mut self, block: &Block, verify_cert: bool) -> Result<(), CoreError> {
        let height = block.header.height;
        if !self.protocol.is_supported_at(height) {
            return Err(CoreError::UpgradeRequired {
                height,
                version: self.protocol.version_at(height),
            });
        }
        let expected = self.protocol.version_at(height);
        if block.header.protocol_version != expected {
            return Err(CoreError::WrongProtocolVersion {
                height,
                expected,
                got: block.header.protocol_version,
            });
        }
        if block.transactions.len() > crate::block::MAX_TRANSACTIONS_PER_BLOCK {
            return Err(CoreError::TooManyTransactions {
                max: crate::block::MAX_TRANSACTIONS_PER_BLOCK,
                got: block.transactions.len(),
            });
        }
        if block.evidence.len() > MAX_EVIDENCE_PER_BLOCK {
            return Err(CoreError::TooMuchEvidence {
                max: MAX_EVIDENCE_PER_BLOCK,
                got: block.evidence.len(),
            });
        }

        // Verify the commit certificate BEFORE mutating any state, using the
        // validator set active at entry (i.e. the set that was active when the
        // precommits were cast). This makes `commit_participants` an
        // independently verified fact rather than a trusted proposer claim.
        // Skipped only for proposal-time preview, where the certificate does
        // not exist yet.
        if verify_cert {
            self.verify_commit_certificate(block)?;
        }
        // Participation for downtime accounting comes from the PREVIOUS block's
        // commit, carried inside this proposal. It is verified on every path
        // (including proposal preview) so a bad one is rejected before anyone
        // votes for the block, not after it fails to apply.
        let last_commit_mask = self.verify_last_commit(block)?;

        self.apply_evidence(&block.evidence, height, expected)?;

        let ctx = TxContext {
            height,
            protocol_version: expected,
            proposer: self.proposer_address(&block.header, expected)?,
        };
        for tx in &block.transactions {
            self.apply_transaction(tx, ctx)?;
        }
        // The next block's base fee follows how full this one was.
        if expected >= STAKING_VERSION {
            self.base_fee = self
                .staking
                .fee
                .next_base_fee(self.base_fee, block.transactions.len())
                .ok_or(CoreError::Overflow)?;
        }

        // Height 1's parent is genesis, which has no commit, so there is nothing
        // to fold in yet. This runs before the epoch boundary so the last
        // commit of an epoch is counted in that epoch's window, not the next.
        if block.header.height >= 2 {
            self.account_downtime(&last_commit_mask, height, expected)?;
        }
        self.settle_staking(height, expected)?;
        Ok(())
    }

    /// The account that earns this block's tips: the validator in the
    /// proposer's seat. Before staking there are no tips.
    fn proposer_address(
        &self,
        header: &crate::block::BlockHeader,
        protocol_version: u32,
    ) -> Result<Option<Address>, CoreError> {
        // The genesis block has no proposer and carries no transactions; on a
        // network that starts on staking its set is only created while it applies.
        if protocol_version < STAKING_VERSION || header.height == 0 {
            return Ok(None);
        }
        let member = self
            .active_set_at(header.height)
            .and_then(|set| set.members.get(usize::from(header.proposer)))
            .ok_or(CoreError::InvalidValidator {
                id: header.proposer,
            })?;
        Ok(Some(Address::from_public_key(&member.key)))
    }

    /// What `signed` pays in fees under the rules at `ctx`. Before fees exist
    /// a transaction that offers any is refused, so the two sides of the
    /// switch cannot disagree about a block.
    fn fee_charge(
        &self,
        signed: &SignedTransaction,
        ctx: TxContext,
    ) -> Result<crate::fees::Charge, CoreError> {
        let tx = &signed.tx;
        if ctx.protocol_version < STAKING_VERSION {
            if tx.fee_cap != 0 || tx.tip != 0 {
                return Err(CoreError::FeesNotActive);
            }
            return Ok(crate::fees::Charge { burned: 0, tip: 0 });
        }
        crate::fees::charge(self.base_fee, tx.fee_cap, tx.tip).ok_or(
            CoreError::FeeCapBelowBaseFee {
                base_fee: self.base_fee,
                fee_cap: tx.fee_cap,
            },
        )
    }

    /// The base fee the next block will charge each transaction.
    pub fn base_fee(&self) -> Amount {
        self.base_fee
    }

    /// Slash for equivocation. Before staking the evidence names a seat of the
    /// fixed validator set. Under staking it names a key, and the punishment
    /// lands on that key's registry entry whether or not it is in the active
    /// set any more.
    fn apply_evidence(
        &mut self,
        evidence: &[EquivocationEvidence],
        height: u64,
        protocol_version: u32,
    ) -> Result<(), CoreError> {
        for item in evidence {
            if protocol_version >= STAKING_VERSION {
                self.apply_staking_evidence(item, height)?;
            } else {
                self.apply_equivocation_evidence(item)?;
            }
        }
        Ok(())
    }

    /// Apply evidence the way the block at `height` would, for a proposer that
    /// is deciding what to include. The state is changed only if it succeeds.
    pub fn apply_evidence_at(
        &mut self,
        evidence: &EquivocationEvidence,
        height: u64,
    ) -> Result<(), CoreError> {
        let version = self.protocol.version_at(height);
        self.apply_evidence(std::slice::from_ref(evidence), height, version)
    }

    /// Punish a key that signed two conflicting votes: burn a share of
    /// everything it has locked (unbonding stake included, so leaving does not
    /// help) and ban it for good.
    ///
    /// Refused unless the key is in the registry and not yet banned, and the
    /// votes are from before this block. Anyone can make a key and sign two
    /// conflicting votes for nothing, and every accepted proof is kept for
    /// replay protection, so proof that punishes nobody would be a free way to
    /// grow the state. A banned key cannot be punished twice either.
    fn apply_staking_evidence(
        &mut self,
        evidence: &EquivocationEvidence,
        height: u64,
    ) -> Result<(), CoreError> {
        evidence.verify_signer(&self.chain_id)?;
        if evidence.vote_a.vote.height >= height {
            return Err(CoreError::InvalidEvidence(
                "evidence is about a height that has not finished".into(),
            ));
        }
        // The key must have been in the active set at the height it is accused
        // of signing at, and that set must still be on record. Without this a
        // key that bonded later, or never sat in the set, could be charged for
        // votes it had no right to cast, and old evidence could be replayed
        // after the stake it concerns is long gone. The sets kept are the last
        // `ACTIVE_SET_HISTORY`, so evidence has to arrive within about that many
        // epochs; the stake it hits is still locked by then, because unbonding
        // takes far longer than that.
        match self.active_set_at(evidence.vote_a.vote.height) {
            None => {
                return Err(CoreError::InvalidEvidence(
                    "evidence is too old: the validator set at that height is no longer on record"
                        .into(),
                ))
            }
            Some(set) if !set.members.iter().any(|m| m.key == evidence.signer) => {
                return Err(CoreError::InvalidEvidence(
                    "evidence is against a key that was not in the validator set at that height"
                        .into(),
                ))
            }
            Some(_) => {}
        }
        match self.registry.get(&evidence.signer) {
            None => {
                return Err(CoreError::InvalidEvidence(
                    "evidence is against a key with no stake".into(),
                ))
            }
            Some(entry) if entry.banned => {
                return Err(CoreError::InvalidEvidence(
                    "evidence is against a key that is already banned".into(),
                ))
            }
            Some(_) => {}
        }
        if !self
            .applied_evidence_hashes
            .insert(evidence.evidence_hash())
        {
            return Err(CoreError::EvidenceReplay {
                hash: evidence.evidence_hash(),
            });
        }
        self.registry
            .slash(&evidence.signer, self.staking.equivocation_slash_bps)?;
        self.registry.ban(&evidence.signer)?;
        Ok(())
    }

    /// Count absences toward downtime slashing.
    ///
    /// Before staking this works on the fixed validator numbers. Under staking
    /// the counters live on registry entries, and a block's commit is read
    /// against the active set that signed it. A commit is only counted when
    /// that set is also the one in force for this block: the one commit that
    /// straddles an epoch boundary belongs to two windows, and is left out of
    /// both rather than counted against the wrong validators.
    fn account_downtime(
        &mut self,
        commit_participants: &ValidatorBitmap,
        height: u64,
        protocol_version: u32,
    ) -> Result<(), CoreError> {
        if protocol_version < STAKING_VERSION {
            return self.apply_downtime_for_block(commit_participants);
        }
        let Some(signed_by) = self.active_set_at(height - 1) else {
            return Ok(());
        };
        let Some(current) = self.active_set_at(height) else {
            return Ok(());
        };
        if signed_by.start_height != current.start_height {
            return Ok(());
        }
        let absent: Vec<_> = signed_by
            .members
            .iter()
            .enumerate()
            .filter(|(seat, _)| !commit_participants.contains(*seat))
            .map(|(_, m)| m.key)
            .collect();
        for key in absent {
            self.registry.note_missed(&key);
        }
        Ok(())
    }

    /// Verify the previous block's commit carried in `block` and return the
    /// participation mask it proves.
    ///
    /// Checked: every vote is a Precommit for height `h - 1` and for exactly the
    /// block this one builds on (`prev_hash`); one round only; distinct
    /// validators; valid signatures; and at least the supermajority floor, so a
    /// proposer cannot mark honest validators absent by attaching a token
    /// handful of votes.
    ///
    /// Not checked: whether each signer is still bonded. A validator slashed by
    /// the previous block itself legitimately signed before that happened, and
    /// the previous block's own certificate already passed the active-validator
    /// check when it was applied.
    fn verify_last_commit(&self, block: &Block) -> Result<ValidatorBitmap, CoreError> {
        let height = block.header.height;
        if height <= 1 {
            if !block.last_commit_precommits.is_empty() {
                return Err(CoreError::InvalidCommitCertificate(
                    "block above genesis-only parent carries a last commit".into(),
                ));
            }
            return Ok(ValidatorBitmap::empty(self.view_at(height).len()));
        }
        // Read against the validators of the block being certified, not of the
        // one being built: the set can change between them.
        let view = self.commit_view_at(height - 1);
        let mut seen = vec![false; view.len()];
        let mut mask = ValidatorBitmap::empty(view.len());
        let mut round: Option<u32> = None;
        for signed in &block.last_commit_precommits {
            let vote = &signed.vote;
            if vote.vote_type != VoteType::Precommit
                || vote.height != height - 1
                || vote.block_hash != block.header.prev_hash
            {
                return Err(CoreError::InvalidCommitCertificate(
                    "last commit vote is not a precommit for the parent block".into(),
                ));
            }
            if !view.contains(vote.validator) {
                return Err(CoreError::InvalidValidator { id: vote.validator });
            }
            if seen[vote.validator as usize] {
                return Err(CoreError::InvalidCommitCertificate(
                    "duplicate validator in last commit".into(),
                ));
            }
            match round {
                None => round = Some(vote.round),
                Some(r) if r != vote.round => {
                    return Err(CoreError::InvalidCommitCertificate(
                        "last commit mixes precommits from different rounds".into(),
                    ));
                }
                Some(_) => {}
            }
            if !verify_signed_vote(&self.chain_id, &view, vote, &signed.signature) {
                return Err(CoreError::InvalidCommitCertificate(
                    "invalid signature in last commit".into(),
                ));
            }
            seen[vote.validator as usize] = true;
            mask.set(vote.validator as usize);
        }
        // Weighted by stake. Signers are not filtered by activity here: a
        // validator that signed the previous block may have been slashed by
        // applying it, and its signature still counts for that block.
        let signed_power = view.mask_power(&mask);
        if signed_power < self.commit_quorum_at(height - 1) {
            return Err(CoreError::InvalidCommitCertificate(
                "last commit below supermajority".into(),
            ));
        }
        Ok(mask)
    }

    /// Independently verify that `commit_participants` is backed by a valid
    /// supermajority of signed precommits for this exact block proposal.
    ///
    /// Guarantees enforced identically on every node:
    /// - each precommit signature is valid for its claimed validator;
    /// - each precommit is a Precommit for this block's height and proposal hash;
    /// - no duplicate validators;
    /// - every certified validator was active (bonded) when it precommitted;
    /// - `commit_participants` equals exactly the set derived from the
    ///   certificate (a proposer cannot mark someone present without a
    ///   signature, nor mark a certified validator absent);
    /// - the certificate meets the supermajority floor (a genuine quorum
    ///   finalized this block).
    ///
    /// Genesis (height 0) has no certificate and is exempt.
    fn verify_commit_certificate(&self, block: &Block) -> Result<(), CoreError> {
        if block.header.height == 0 {
            return Ok(());
        }

        let proposal_hash = block.proposal_hash();
        let view = self.view_at(block.header.height);
        let mut seen = vec![false; view.len()];
        let mut derived_mask = ValidatorBitmap::empty(view.len());
        // A quorum only means something within one round: precommits cast in
        // different rounds were never a single decision, so they cannot be
        // pooled into one certificate.
        let mut cert_round: Option<u32> = None;

        for signed in &block.commit_precommits {
            let vote = &signed.vote;
            if vote.vote_type != VoteType::Precommit {
                return Err(CoreError::InvalidCommitCertificate(
                    "certificate contains a non-precommit vote".into(),
                ));
            }
            if vote.height != block.header.height {
                return Err(CoreError::InvalidCommitCertificate(
                    "precommit height does not match block".into(),
                ));
            }
            if vote.block_hash != proposal_hash {
                return Err(CoreError::InvalidCommitCertificate(
                    "precommit is not for this block's proposal hash".into(),
                ));
            }
            match cert_round {
                None => cert_round = Some(vote.round),
                Some(round) if round != vote.round => {
                    return Err(CoreError::InvalidCommitCertificate(
                        "certificate mixes precommits from different rounds".into(),
                    ));
                }
                Some(_) => {}
            }
            if !view.contains(vote.validator) {
                return Err(CoreError::InvalidValidator { id: vote.validator });
            }
            if seen[vote.validator as usize] {
                return Err(CoreError::InvalidCommitCertificate(
                    "duplicate validator in certificate".into(),
                ));
            }
            if view.power(vote.validator) == 0 {
                return Err(CoreError::InvalidCommitCertificate(
                    "precommit from inactive/slashed validator".into(),
                ));
            }
            if !verify_signed_vote(&self.chain_id, &view, vote, &signed.signature) {
                return Err(CoreError::InvalidCommitCertificate(
                    "invalid precommit signature".into(),
                ));
            }
            seen[vote.validator as usize] = true;
            derived_mask.set(vote.validator as usize);
        }

        if block.commit_participants != derived_mask {
            return Err(CoreError::InvalidCommitCertificate(
                "commit_participants does not match signed certificate".into(),
            ));
        }

        if view.mask_power(&derived_mask) < view.quorum_power() {
            return Err(CoreError::InvalidCommitCertificate(
                "certificate below supermajority".into(),
            ));
        }

        Ok(())
    }

    fn apply_equivocation_evidence(
        &mut self,
        evidence: &EquivocationEvidence,
    ) -> Result<(), CoreError> {
        evidence.verify(&self.chain_id, &self.validator_set)?;
        let hash = evidence.evidence_hash();
        if !self.applied_evidence_hashes.insert(hash) {
            return Err(CoreError::EvidenceReplay { hash });
        }
        self.slash_equivocation(evidence.validator())?;
        Ok(())
    }

    fn apply_downtime_for_block(
        &mut self,
        commit_participants: &ValidatorBitmap,
    ) -> Result<(), CoreError> {
        let threshold = DEV_DOWNTIME_WINDOW_BLOCKS;

        // Phase 1 — SLASH DECISION from participation history of *prior* finalized
        // blocks only (the counters were fully populated by blocks < this one).
        //
        // This ordering is deliberate: the slash decision must not depend on this
        // block's own `commit_participants`, so that a proposer can compute the
        // block's `state_root` before it knows the final commit set (at proposal
        // time `commit_participants` is 0). Preview and real application therefore
        // reach the identical slash decision and identical state_root.
        for vid in 0..self.validator_count() {
            if !self.validator_active(vid as ValidatorId)? {
                continue;
            }
            if self.consecutive_absent_blocks[vid] >= threshold {
                self.slash_downtime(vid as ValidatorId)?;
                self.consecutive_absent_blocks[vid] = 0;
            }
        }

        // Phase 2 — fold THIS block's participation into the counters for future
        // blocks. Counters are deterministic (same commit_participants on every
        // node) but are not part of state_root, so this does not affect the root.
        for vid in 0..self.validator_count() {
            if !self.validator_active(vid as ValidatorId)? {
                self.consecutive_absent_blocks[vid] = 0;
                continue;
            }
            let participated = commit_participants.contains(vid);
            if participated {
                self.consecutive_absent_blocks[vid] = 0;
            } else {
                self.consecutive_absent_blocks[vid] =
                    self.consecutive_absent_blocks[vid].saturating_add(1);
            }
        }
        Ok(())
    }

    /// Validate without mutating state.
    pub fn validate_transaction(
        &self,
        signed: &SignedTransaction,
        ctx: TxContext,
    ) -> Result<(), CoreError> {
        if !signed.verify(&self.chain_id) {
            return Err(CoreError::InvalidSignature);
        }
        // Before the version that introduces staking, a staking transaction is
        // not merely useless but invalid, so nodes that have not activated it
        // and nodes that have cannot disagree about a block.
        if signed.tx.body.is_staking() && ctx.protocol_version < STAKING_VERSION {
            return Err(StakingError::NotActiveYet {
                needs_version: STAKING_VERSION,
                at_version: ctx.protocol_version,
            }
            .into());
        }

        let sender = Address::from_public_key(&signed.tx.sender);
        let fee = self
            .fee_charge(signed, ctx)?
            .total()
            .ok_or(CoreError::Overflow)?;
        let need = signed
            .tx
            .debit()
            .checked_add(fee)
            .ok_or(CoreError::Overflow)?;
        let default_account = Account::default();
        let sender_acct = match self.accounts.get(&sender) {
            Some(acct) => acct,
            None if need > 0 => return Err(CoreError::InsufficientBalance { have: 0, need }),
            None => &default_account,
        };

        if sender_acct.nonce != signed.tx.nonce {
            return Err(CoreError::InvalidNonce {
                expected: sender_acct.nonce,
                got: signed.tx.nonce,
            });
        }

        if sender_acct.balance < need {
            return Err(CoreError::InsufficientBalance {
                have: sender_acct.balance,
                need,
            });
        }

        // Refuse here, not only at apply time, so an unusable transaction never
        // reaches the mempool or a proposal.
        if sender_acct.nonce.checked_add(1).is_none() {
            return Err(CoreError::Overflow);
        }

        let key = &signed.tx.sender;
        match &signed.tx.body {
            TxBody::Transfer { recipient, value } => {
                if *recipient != sender {
                    let held = self.accounts.get(recipient).map_or(0, |a| a.balance);
                    if held.checked_add(*value).is_none() {
                        return Err(CoreError::Overflow);
                    }
                }
            }
            TxBody::Bond { kem_key, amount } => {
                self.registry
                    .check_bond(key, kem_key, *amount, self.min_bond()?)?;
            }
            TxBody::BeginUnbond { amount } => {
                self.check_withdrawable(key, *amount, ctx.height)?;
                self.registry
                    .check_begin_unbond(key, *amount, self.release_height(ctx.height)?)?;
            }
            TxBody::Unjail => self.registry.check_unjail(key, ctx.height)?,
        }
        Ok(())
    }

    /// Refuse a withdrawal that reaches into stake still under a lock.
    fn check_withdrawable(
        &self,
        key: &[u8; qubit_crypto::DSA_PUBKEY_LEN],
        amount: Amount,
        height: u64,
    ) -> Result<(), CoreError> {
        let withdrawable = self.registry.withdrawable(key, height);
        // An unknown key or an amount above the bond is the registry's error
        // to report, so only a lock is refused here.
        let held = self.registry.get(key).map_or(0, |e| e.bonded);
        if amount <= held && amount > withdrawable {
            return Err(StakingError::StillLocked {
                withdrawable,
                asked: amount,
            }
            .into());
        }
        Ok(())
    }

    /// The block at which stake withdrawn at `height` goes back to its owner.
    fn release_height(&self, height: u64) -> Result<u64, CoreError> {
        height
            .checked_add(self.staking.unbonding_blocks)
            .ok_or(CoreError::Overflow)
    }

    pub fn apply_transaction(
        &mut self,
        signed: &SignedTransaction,
        ctx: TxContext,
    ) -> Result<(), CoreError> {
        self.validate_transaction(signed, ctx)?;

        let sender = Address::from_public_key(&signed.tx.sender);
        let charge = self.fee_charge(signed, ctx)?;
        let debit = signed
            .tx
            .debit()
            .checked_add(charge.total().ok_or(CoreError::Overflow)?)
            .ok_or(CoreError::Overflow)?;
        let key = &signed.tx.sender;

        // The registry changes first: it is the part that can refuse, and it
        // refuses before changing anything, so a failure here leaves the
        // accounts untouched too.
        match &signed.tx.body {
            TxBody::Transfer { .. } => {}
            TxBody::Bond { kem_key, amount } => {
                let min_bond = self.min_bond()?;
                self.registry.bond(key, kem_key, *amount, min_bond)?;
            }
            TxBody::BeginUnbond { amount } => {
                let release = self.release_height(ctx.height)?;
                self.registry.begin_unbond(key, *amount, release)?;
            }
            TxBody::Unjail => self.registry.unjail(key, ctx.height)?,
        }

        let sender_acct = self.accounts.entry(sender).or_default();
        let new_balance = sender_acct
            .balance
            .checked_sub(debit)
            .ok_or(CoreError::Overflow)?;
        let new_nonce = sender_acct
            .nonce
            .checked_add(1)
            .ok_or(CoreError::Overflow)?;
        sender_acct.balance = new_balance;
        sender_acct.nonce = new_nonce;

        // The base fee is not credited to anyone: those coins are gone. The tip
        // goes to the proposer.
        if let (Some(proposer), true) = (ctx.proposer, charge.tip > 0) {
            let account = self.accounts.entry(proposer).or_default();
            account.balance = account
                .balance
                .checked_add(charge.tip)
                .ok_or(CoreError::Overflow)?;
        }

        if let TxBody::Transfer { recipient, value } = &signed.tx.body {
            // For a transfer to oneself the sender's balance was already reduced
            // above, so the credit lands on top of that and the total is unchanged.
            let recipient_acct = self.accounts.entry(*recipient).or_default();
            recipient_acct.balance = recipient_acct
                .balance
                .checked_add(*value)
                .ok_or(CoreError::Overflow)?;
        }

        Ok(())
    }

    /// The staking work the genesis block does: nothing, unless the schedule
    /// starts staking at height 1, when it hands the fixed validators over.
    /// Errors are left for applying the block to report.
    pub fn settle_genesis(&mut self) {
        let _ = self.settle_staking(0, self.protocol.version_at(0));
    }

    /// The staking work that ends a block: pay out matured withdrawals, and at
    /// an epoch boundary choose the next active set. Under a protocol version
    /// that predates staking it does nothing, except in the last block before
    /// staking starts, where it converts the fixed validators (see
    /// `activate_staking`).
    fn settle_staking(&mut self, height: u64, protocol_version: u32) -> Result<(), CoreError> {
        // The block before staking starts hands the fixed validators over, so
        // the first staking block already has a set to run it.
        // (A network that starts on staking has no block before its first, so
        // its genesis block does the handover itself.)
        if (protocol_version < STAKING_VERSION || height == 0)
            && self.active_sets.is_empty()
            && self.protocol.version_at(height + 1) >= STAKING_VERSION
        {
            self.activate_staking(height + 1)?;
        }
        if protocol_version < STAKING_VERSION {
            return Ok(());
        }
        self.release_matured_stake(height)?;
        self.release_vested(height)?;
        if self.is_epoch_boundary(height) {
            self.run_epoch_boundary(height)?;
        }
        Ok(())
    }

    /// Move what each grant has unlocked by `height` to its owner's balance.
    fn release_vested(&mut self, height: u64) -> Result<(), CoreError> {
        for i in 0..self.grants.len() {
            let amount = self.grants[i].releasable_at(height);
            if amount == 0 {
                continue;
            }
            let owner = self.grants[i].owner;
            let account = self.accounts.entry(owner).or_default();
            account.balance = account
                .balance
                .checked_add(amount)
                .ok_or(CoreError::Overflow)?;
            self.grants[i].released += amount;
        }
        Ok(())
    }

    /// Return withdrawn stake whose lock has run out to its owners' accounts.
    fn release_matured_stake(&mut self, height: u64) -> Result<(), CoreError> {
        for (key, amount) in self.registry.release_matured(height) {
            let account = self
                .accounts
                .entry(Address::from_public_key(&key))
                .or_default();
            account.balance = account
                .balance
                .checked_add(amount)
                .ok_or(CoreError::Overflow)?;
        }
        Ok(())
    }

    /// A commitment to everything that decides how future blocks execute:
    /// chain identity, the protocol schedule, the staking numbers, the validator keys, each bond
    /// and absence counter, the validator registry and active sets, the evidence already applied, and every account.
    /// Anything left out could differ between two nodes without their roots
    /// showing it. Each section is length-prefixed so one cannot be read as
    /// part of the next, and the version in the domain tag changes whenever
    /// the layout does.
    pub fn state_root(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"qubit-state-root/v7");
        self.chain_id.encode(&mut buf);

        let activations = self.protocol.activations();
        (activations.len() as u32).encode(&mut buf);
        for (height, version) in activations {
            height.encode(&mut buf);
            version.encode(&mut buf);
        }

        self.staking.encode(&mut buf);
        self.base_fee.encode(&mut buf);
        crate::vesting::encode_grants(&self.grants, &mut buf);

        self.validator_set.encode(&mut buf);
        (self.validator_count() as u32).encode(&mut buf);
        for vid in 0..self.validator_count() {
            self.validator_bonds[vid].encode(&mut buf);
            self.consecutive_absent_blocks[vid].encode(&mut buf);
        }

        self.registry.encode(&mut buf);
        (self.active_sets.len() as u32).encode(&mut buf);
        for set in &self.active_sets {
            set.encode(&mut buf);
        }

        // A set has no order of its own, so sort for a stable encoding.
        let mut evidence: Vec<_> = self.applied_evidence_hashes.iter().collect();
        evidence.sort();
        (evidence.len() as u32).encode(&mut buf);
        for hash in evidence {
            hash.encode(&mut buf);
        }

        let mut entries: Vec<_> = self.accounts.iter().collect();
        entries.sort_by_key(|(id, _)| id.0);
        (entries.len() as u32).encode(&mut buf);
        for (id, acct) in entries {
            id.0.encode(&mut buf);
            acct.balance.encode(&mut buf);
            acct.nonce.encode(&mut buf);
        }
        hash256(&buf)
    }

    pub fn validator_bonded_stake(&self, id: ValidatorId) -> Result<Amount, CoreError> {
        if !self.is_validator(id) {
            return Err(CoreError::InvalidValidator { id });
        }
        Ok(self.validator_bonds[id as usize])
    }

    /// A validator's weight in votes: its bonded stake while it is active, and
    /// nothing otherwise.
    pub fn voting_power(&self, id: ValidatorId) -> Amount {
        match self.validator_active(id) {
            Ok(true) => self.validator_bonds[id as usize],
            _ => 0,
        }
    }

    /// Every validator id in the set. Built from the count as a `usize` range
    /// and converted per id, because a set of exactly 256 has a count that
    /// does not fit in a `ValidatorId`.
    pub fn validator_ids(&self) -> impl Iterator<Item = ValidatorId> {
        (0..self.validator_count()).map(|i| i as ValidatorId)
    }

    /// Combined weight of every active validator.
    pub fn total_voting_power(&self) -> Amount {
        self.validator_ids()
            .map(|id| self.voting_power(id))
            .fold(0, Amount::saturating_add)
    }

    /// The smallest weight that is strictly more than two thirds of the total.
    /// A quorum is any set of votes at or above this, so two quorums always
    /// overlap in more than a third of the weight.
    pub fn quorum_power(&self) -> Amount {
        let total = self.total_voting_power();
        // floor(2*total/3) + 1, split so it cannot overflow.
        (total / 3) * 2 + (total % 3) * 2 / 3 + 1
    }

    /// The smallest weight that is strictly more than one third of the total.
    /// If that much weight has reached a round, at least some of it is honest
    /// (faults hold at most a third), so moving to that round is safe, and
    /// less than that is not reason enough to leave the round we are in.
    pub fn skip_power(&self) -> Amount {
        self.total_voting_power() / 3 + 1
    }

    /// Combined weight of the validators in `mask`, counting only those that
    /// are active in this state.
    pub fn mask_voting_power(&self, mask: &ValidatorBitmap) -> Amount {
        self.validator_ids()
            .filter(|id| mask.contains(*id as usize))
            .map(|id| self.voting_power(id))
            .fold(0, Amount::saturating_add)
    }

    pub fn validator_active(&self, id: ValidatorId) -> Result<bool, CoreError> {
        let stake = self.validator_bonded_stake(id)?;
        Ok(stake >= DEV_TESTNET_MIN_ACTIVE_STAKE)
    }

    pub fn set_validator_bonded_stake(
        &mut self,
        id: ValidatorId,
        bonded: Amount,
    ) -> Result<(), CoreError> {
        if !self.is_validator(id) {
            return Err(CoreError::InvalidValidator { id });
        }
        // Every weight sum in consensus relies on the bonds fitting in one
        // `Amount`, so a change that would break that is refused here.
        let others = self
            .validator_bonds
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != id as usize)
            .try_fold(0 as Amount, |acc, (_, b)| acc.checked_add(*b))
            .ok_or(CoreError::Overflow)?;
        others.checked_add(bonded).ok_or(CoreError::Overflow)?;
        self.validator_bonds[id as usize] = bonded;
        Ok(())
    }

    pub fn slash_equivocation(&mut self, id: ValidatorId) -> Result<(), CoreError> {
        if !self.is_validator(id) {
            return Err(CoreError::InvalidValidator { id });
        }
        let bonded = self.validator_bonds[id as usize];
        let slash_bps = DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS;
        let slash_amount = basis_points_of(bonded, slash_bps);
        self.validator_bonds[id as usize] = bonded.saturating_sub(slash_amount);
        Ok(())
    }

    pub fn slash_downtime(&mut self, id: ValidatorId) -> Result<(), CoreError> {
        if !self.is_validator(id) {
            return Err(CoreError::InvalidValidator { id });
        }
        let bonded = self.validator_bonds[id as usize];
        let slash_bps = DEV_TESTNET_SLASH_DOWNTIME_PCT_BPS;
        let slash_amount = basis_points_of(bonded, slash_bps);
        self.validator_bonds[id as usize] = bonded.saturating_sub(slash_amount);
        Ok(())
    }

    pub fn consecutive_absent_blocks(&self, id: ValidatorId) -> Result<u32, CoreError> {
        if !self.is_validator(id) {
            return Err(CoreError::InvalidValidator { id });
        }
        Ok(self.consecutive_absent_blocks[id as usize])
    }

    /// Export the complete, deterministic application state for durable storage.
    ///
    /// This captures every field that contributes to `state_root` (accounts,
    /// validator bonds) plus the two fields that are deterministic-but-not-hashed
    /// and would otherwise have to be re-derived by replaying blocks
    /// (`applied_evidence_hashes` for replay protection, `consecutive_absent_blocks`
    /// for downtime accounting). Persisting them directly lets a restarted node
    /// resume without re-applying its entire local history.
    pub fn export_snapshot(&self) -> StateSnapshot {
        let mut accounts: Vec<(Address, Account)> = self
            .accounts
            .iter()
            .map(|(a, acc)| (*a, acc.clone()))
            .collect();
        accounts.sort_by_key(|(a, _)| a.0);
        let mut applied_evidence_hashes: Vec<[u8; 32]> =
            self.applied_evidence_hashes.iter().copied().collect();
        applied_evidence_hashes.sort();
        StateSnapshot {
            chain_id: self.chain_id,
            protocol: self.protocol.clone(),
            accounts,
            validator_bonds: self.validator_bonds.clone(),
            applied_evidence_hashes,
            consecutive_absent_blocks: self.consecutive_absent_blocks.clone(),
            registry: self.registry.clone(),
            active_sets: self.active_sets.clone(),
            staking: self.staking,
            base_fee: self.base_fee,
            grants: self.grants.clone(),
        }
    }

    /// Reconstruct a `StateMachine` from a previously exported snapshot. Fails
    /// when the snapshot was saved for a different number of validators than
    /// the registry it is being restored against.
    pub fn from_snapshot(
        validator_set: ValidatorSetKeys,
        snapshot: StateSnapshot,
    ) -> Result<Self, CoreError> {
        snapshot.staking.validate()?;
        for g in &snapshot.grants {
            g.validate()?;
        }
        let count = validator_set.len();
        if snapshot.validator_bonds.len() != count
            || snapshot.consecutive_absent_blocks.len() != count
        {
            return Err(CoreError::InvalidEncoding);
        }
        // The same bound `set_validator_bonded_stake` keeps, so a snapshot
        // cannot smuggle in bonds whose total does not fit.
        snapshot
            .validator_bonds
            .iter()
            .try_fold(0 as Amount, |acc, b| acc.checked_add(*b))
            .ok_or(CoreError::InvalidEncoding)?;
        let mut accounts = BTreeMap::new();
        for (addr, acct) in snapshot.accounts {
            accounts.insert(addr, acct);
        }
        Ok(Self {
            // From the snapshot, never recomputed: the id must outlive any
            // change to the validator set.
            chain_id: snapshot.chain_id,
            protocol: snapshot.protocol,
            validator_set,
            accounts,
            validator_bonds: snapshot.validator_bonds,
            applied_evidence_hashes: snapshot.applied_evidence_hashes.into_iter().collect(),
            consecutive_absent_blocks: snapshot.consecutive_absent_blocks,
            registry: snapshot.registry,
            active_sets: snapshot.active_sets,
            staking: snapshot.staking,
            base_fee: snapshot.base_fee,
            grants: snapshot.grants,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Decode;

    #[test]
    fn the_root_changes_with_every_part_of_consensus_state() {
        let base = StateMachine::new_for_network("qubit-devnet", ValidatorSetKeys::dev_derived());
        let root = base.state_root();
        assert_eq!(root, base.state_root());

        let mut absent = base.clone();
        absent.consecutive_absent_blocks[1] = 1;
        assert_ne!(absent.state_root(), root, "absence counters");

        let mut evidence = base.clone();
        evidence.applied_evidence_hashes.insert([7u8; 32]);
        assert_ne!(evidence.state_root(), root, "applied evidence");

        let mut bond = base.clone();
        bond.set_validator_bonded_stake(0, 5).unwrap();
        assert_ne!(bond.state_root(), root, "bonds");

        let mut chain = base.clone();
        chain.chain_id = [9u8; 32];
        assert_ne!(chain.state_root(), root, "chain id");

        let mut schedule = base.clone();
        schedule.protocol = ProtocolSchedule::new(vec![(0, 1), (100, 2)]).unwrap();
        assert_ne!(schedule.state_root(), root, "protocol schedule");

        let mut keys = base.clone();
        // Same size, but two validators swap keys.
        let k = &base.validator_set;
        keys.validator_set = ValidatorSetKeys::new(
            vec![
                k.dsa(1).clone(),
                k.dsa(0).clone(),
                k.dsa(2).clone(),
                k.dsa(3).clone(),
            ],
            vec![
                k.kem(0).clone(),
                k.kem(1).clone(),
                k.kem(2).clone(),
                k.kem(3).clone(),
            ],
        );
        assert_ne!(keys.state_root(), root, "validator keys");
    }

    #[test]
    fn evidence_order_does_not_change_the_root() {
        let mut a = StateMachine::new(ValidatorSetKeys::dev_derived());
        let mut b = a.clone();
        for h in [[1u8; 32], [2u8; 32], [3u8; 32]] {
            a.applied_evidence_hashes.insert(h);
        }
        for h in [[3u8; 32], [1u8; 32], [2u8; 32]] {
            b.applied_evidence_hashes.insert(h);
        }
        assert_eq!(a.state_root(), b.state_root());
    }

    #[test]
    fn skip_power_is_just_over_a_third() {
        let mut state = StateMachine::new(ValidatorSetKeys::dev_derived());
        for id in 0..4 {
            state
                .set_validator_bonded_stake(id, DEV_TESTNET_MIN_ACTIVE_STAKE)
                .unwrap();
        }
        let total = state.total_voting_power();
        assert!(state.skip_power() * 3 > total);
        assert!((state.skip_power() - 1) * 3 <= total);
    }

    #[test]
    fn full_size_set_has_power_for_every_validator() {
        // 256 is the largest allowed set; its count does not fit in a u8.
        let set = crate::validator_set::cycled_dev_set(MAX_VALIDATORS);
        let mut state = StateMachine::new(set);
        for id in state.validator_ids().collect::<Vec<_>>() {
            state
                .set_validator_bonded_stake(id, DEV_TESTNET_MIN_ACTIVE_STAKE)
                .unwrap();
        }
        assert_eq!(state.validator_ids().count(), MAX_VALIDATORS);
        assert_eq!(
            state.total_voting_power(),
            DEV_TESTNET_MIN_ACTIVE_STAKE * MAX_VALIDATORS as Amount
        );
        assert!(state.voting_power(255) > 0);
    }

    #[test]
    fn bonds_that_overflow_in_total_are_refused() {
        let mut state = StateMachine::new(ValidatorSetKeys::dev_derived());
        state.set_validator_bonded_stake(0, Amount::MAX).unwrap();
        assert!(matches!(
            state.set_validator_bonded_stake(1, 1),
            Err(CoreError::Overflow)
        ));
        // Replacing the big one is fine; only the sum matters.
        state.set_validator_bonded_stake(0, 5).unwrap();
        state.set_validator_bonded_stake(1, 1).unwrap();
    }

    #[test]
    fn snapshot_with_overflowing_bonds_is_refused() {
        let state = StateMachine::new(ValidatorSetKeys::dev_derived());
        let mut snap = state.export_snapshot();
        snap.validator_bonds[0] = Amount::MAX;
        snap.validator_bonds[1] = 1;
        assert!(StateMachine::from_snapshot(ValidatorSetKeys::dev_derived(), snap).is_err());
    }

    use crate::validator::{MAX_VALIDATORS, VALIDATOR_COUNT};

    fn state_with_validators(n: usize) -> StateMachine {
        use crate::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
        let dsa = (0..n as u8)
            .map(|i| dev_validator_keypair(i).public)
            .collect::<Vec<_>>();
        let kem = (0..n as u8)
            .map(|i| dev_validator_kem_keypair(i).public)
            .collect::<Vec<_>>();
        let mut sm = StateMachine::new(ValidatorSetKeys::new(dsa, kem));
        for id in 0..n as ValidatorId {
            sm.set_validator_bonded_stake(id, DEV_TESTNET_BOND_AMOUNT)
                .unwrap();
        }
        sm
    }

    #[test]
    fn the_quorum_follows_the_number_of_validators() {
        // Smallest vote count that is strictly more than two thirds.
        for (n, needed) in [(1usize, 1u128), (3, 3), (4, 3), (7, 5), (10, 7), (13, 9)] {
            let sm = state_with_validators(n);
            let bond = DEV_TESTNET_BOND_AMOUNT;
            assert_eq!(sm.validator_count(), n);
            assert_eq!(sm.total_voting_power(), n as u128 * bond);
            assert!(sm.quorum_power() > (2 * n as u128 * bond) / 3);
            assert_eq!(sm.quorum_power().div_ceil(bond), needed, "n = {n}");
        }
    }

    #[test]
    fn an_id_past_the_end_is_not_a_validator() {
        let mut sm = state_with_validators(7);
        assert!(sm.is_validator(6) && !sm.is_validator(7));
        assert!(sm.set_validator_bonded_stake(7, 1).is_err());
        assert!(sm.validator_bonded_stake(7).is_err());
    }

    #[test]
    fn a_snapshot_saved_for_other_validators_does_not_restore() {
        let seven = state_with_validators(7);
        let four = StateMachine::new(ValidatorSetKeys::dev_derived());
        let err =
            StateMachine::from_snapshot(ValidatorSetKeys::dev_derived(), seven.export_snapshot())
                .unwrap_err();
        assert!(matches!(err, CoreError::InvalidEncoding));
        // And a matching one still does.
        assert!(StateMachine::from_snapshot(
            ValidatorSetKeys::dev_derived(),
            four.export_snapshot()
        )
        .is_ok());
    }

    #[test]
    fn the_chain_id_depends_on_how_many_validators_there_are() {
        assert_ne!(
            state_with_validators(4).chain_id(),
            state_with_validators(5).chain_id()
        );
    }

    #[test]
    fn a_seven_validator_state_round_trips_through_a_snapshot() {
        let sm = state_with_validators(7);
        let mut buf = Vec::new();
        sm.export_snapshot().encode(&mut buf);
        let (decoded, used) = <StateSnapshot as Decode>::decode(&buf).unwrap();
        assert_eq!(used, buf.len());
        let keys = {
            use crate::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
            ValidatorSetKeys::new(
                (0..7u8)
                    .map(|i| dev_validator_keypair(i).public)
                    .collect::<Vec<_>>(),
                (0..7u8)
                    .map(|i| dev_validator_kem_keypair(i).public)
                    .collect::<Vec<_>>(),
            )
        };
        let restored = StateMachine::from_snapshot(keys, decoded).unwrap();
        assert_eq!(restored.state_root(), sm.state_root());
    }

    #[test]
    fn rejects_a_participation_bitmap_with_extra_bits_or_wrong_length() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();
        let honest = block_with_cert(&sm, &genesis, &[1, 2, 3]);

        // A stray bit past the last validator: same meaning, different bytes.
        let mut stray = honest.clone();
        stray.commit_participants = ValidatorBitmap::from(0b1111_1110);
        assert!(matches!(
            sm.clone().apply_block(&stray).unwrap_err(),
            CoreError::InvalidCommitCertificate(_)
        ));

        // The right validators in a longer buffer.
        let mut long = ValidatorBitmap::empty(12);
        for id in honest.commit_participants.ids() {
            long.set(id);
        }
        let mut padded = honest.clone();
        padded.commit_participants = long;
        assert!(matches!(
            sm.clone().apply_block(&padded).unwrap_err(),
            CoreError::InvalidCommitCertificate(_)
        ));

        // The untouched block is still fine.
        assert!(sm.apply_block(&honest).is_ok());
    }

    #[test]
    fn a_quorum_is_strictly_more_than_two_thirds_of_the_power() {
        let mut sm = StateMachine::new(ValidatorSetKeys::dev_derived());
        let bond = DEV_TESTNET_BOND_AMOUNT;
        for id in 0..VALIDATOR_COUNT as ValidatorId {
            sm.set_validator_bonded_stake(id, bond).unwrap();
        }
        // Four equal validators: three are enough, two are not.
        assert_eq!(sm.total_voting_power(), 4 * bond);
        assert!(2 * bond < sm.quorum_power() && sm.quorum_power() <= 3 * bond);
        assert!(sm.mask_voting_power(&ValidatorBitmap::from(0b0111)) >= sm.quorum_power());
        assert!(sm.mask_voting_power(&ValidatorBitmap::from(0b0011)) < sm.quorum_power());
    }

    #[test]
    fn unequal_stakes_change_who_can_make_a_quorum() {
        let mut sm = StateMachine::new(ValidatorSetKeys::dev_derived());
        let bond = DEV_TESTNET_BOND_AMOUNT;
        // One heavy validator and three light ones.
        sm.set_validator_bonded_stake(0, 10 * bond).unwrap();
        for id in 1..VALIDATOR_COUNT as ValidatorId {
            sm.set_validator_bonded_stake(id, bond).unwrap();
        }
        // Three light validators are three of four heads but a minority of power.
        assert!(sm.mask_voting_power(&ValidatorBitmap::from(0b1110)) < sm.quorum_power());
        // The heavy validator plus one light one clears two thirds.
        assert!(sm.mask_voting_power(&ValidatorBitmap::from(0b0011)) >= sm.quorum_power());
    }

    #[test]
    fn an_inactive_validator_carries_no_power() {
        let mut sm = StateMachine::new(ValidatorSetKeys::dev_derived());
        sm.set_validator_bonded_stake(0, DEV_TESTNET_BOND_AMOUNT)
            .unwrap();
        sm.set_validator_bonded_stake(1, DEV_TESTNET_MIN_ACTIVE_STAKE - 1)
            .unwrap();
        assert_eq!(sm.voting_power(0), DEV_TESTNET_BOND_AMOUNT);
        assert_eq!(sm.voting_power(1), 0);
    }

    #[test]
    fn the_quorum_threshold_cannot_overflow() {
        let mut sm = StateMachine::new(ValidatorSetKeys::dev_derived());
        // The largest bonds whose total still fits: the sum is what has to
        // stay representable, so each of four gets a quarter.
        for id in 0..VALIDATOR_COUNT as ValidatorId {
            sm.set_validator_bonded_stake(id, Amount::MAX / 4).unwrap();
        }
        let quorum = sm.quorum_power();
        assert!(quorum > sm.total_voting_power() / 3 * 2);
        assert!(quorum <= sm.total_voting_power());
    }

    #[test]
    fn basis_points_never_overflow_and_round_down() {
        assert_eq!(basis_points_of(100_000, 500), 5_000);
        assert_eq!(basis_points_of(9_999, 1), 0);
        // Far beyond 64 bits, and at the very top of the range.
        let big: Amount = 1_000_000_000 * 10u128.pow(18);
        assert_eq!(basis_points_of(big, 500), big / 20);
        assert_eq!(basis_points_of(Amount::MAX, 10_000), Amount::MAX);
    }

    #[test]
    fn balances_beyond_64_bits_survive_a_snapshot_round_trip() {
        let keys = ValidatorSetKeys::dev_derived();
        let mut sm = StateMachine::new(keys.clone());
        let who = Address([3u8; 32]);
        let huge: Amount = 5_000_000_000 * 10u128.pow(18);
        assert!(huge > u128::from(u64::MAX));
        sm.insert_account(who, Account::new(huge));
        let restored = StateMachine::from_snapshot(keys, sm.export_snapshot()).unwrap();
        assert_eq!(restored.account(&who).unwrap().balance, huge);
        assert_eq!(restored.state_root(), sm.state_root());
    }

    #[test]
    fn a_restored_state_keeps_the_protocol_schedule_it_was_saved_with() {
        use crate::protocol::ProtocolSchedule;
        let keys = ValidatorSetKeys::dev_derived();
        let schedule = ProtocolSchedule::new(vec![(0, 1), (100, 2)]).unwrap();
        let sm = StateMachine::new(keys.clone()).with_protocol_schedule(schedule.clone());
        let restored = StateMachine::from_snapshot(keys, sm.export_snapshot()).unwrap();
        assert_eq!(restored.protocol_version_at(99), 1);
        assert_eq!(restored.protocol_version_at(100), 2);
    }

    #[test]
    fn the_same_validators_on_two_networks_get_different_chain_ids() {
        let keys = ValidatorSetKeys::dev_derived();
        let a = StateMachine::new_for_network("net-a", keys.clone());
        let b = StateMachine::new_for_network("net-b", keys);
        assert_ne!(a.chain_id(), b.chain_id());
    }

    #[test]
    fn the_chain_id_comes_from_the_snapshot_not_the_validator_set() {
        let keys = ValidatorSetKeys::dev_derived();
        let original = StateMachine::new_for_network("net-a", keys.clone());
        let restored = StateMachine::from_snapshot(keys, original.export_snapshot()).unwrap();
        assert_eq!(restored.chain_id(), original.chain_id());

        // A different validator set restored from the same snapshot must keep
        // the id, which is what lets membership change without forking identity.
        let base = ValidatorSetKeys::dev_derived();
        let mut bytes = base.dsa(0).0;
        bytes[0] ^= 1;
        let other = ValidatorSetKeys::new(
            std::array::from_fn::<_, VALIDATOR_COUNT, _>(|i| {
                if i == 0 {
                    qubit_crypto::DsaPublicKey(bytes)
                } else {
                    base.dsa(i as u8).clone()
                }
            }),
            std::array::from_fn::<_, VALIDATOR_COUNT, _>(|i| base.kem(i as u8).clone()),
        );
        let moved = StateMachine::from_snapshot(other, original.export_snapshot()).unwrap();
        assert_eq!(moved.chain_id(), original.chain_id());
    }

    use crate::consensus_signing::vote_signing_bytes;
    use crate::consensus_vote::{SignedVote, Vote, VoteType};
    use crate::evidence::EquivocationEvidence;
    use crate::genesis::{dev_genesis, dev_keypair, DEV_GENESIS_BALANCE};
    use crate::transaction::Transaction;
    use crate::validator::{DEV_DOWNTIME_WINDOW_BLOCKS, DEV_TESTNET_BOND_AMOUNT};
    use crate::validator_keys::validator_keypair;
    use qubit_crypto::DsaKeypair;

    fn signed_transfer(
        kp: &DsaKeypair,
        recipient: Address,
        value: Amount,
        nonce: u64,
    ) -> SignedTransaction {
        let tx = Transaction::transfer(kp.public.0, recipient, value, nonce);
        let sig = kp.sign(&tx.signing_bytes(&crate::genesis::dev_chain_id()));
        SignedTransaction {
            tx,
            signature: sig.0,
        }
    }

    /// The same key, balance and nonce on a different network must not accept a
    /// transaction signed for this one.
    #[test]
    fn transaction_signed_for_another_chain_is_rejected() {
        let (sm, _) = dev_genesis();
        let kp = dev_keypair(0);
        let tx = Transaction::transfer(kp.public.0, Address([5u8; 32]), 1, 0);
        let other_chain = [0x42u8; 32];
        let sig = kp.sign(&tx.signing_bytes(&other_chain));
        let signed = SignedTransaction {
            tx,
            signature: sig.0,
        };
        assert!(matches!(
            sm.validate_transaction(&signed, sm.tx_context(1)),
            Err(CoreError::InvalidSignature)
        ));
    }

    #[test]
    fn different_validator_sets_give_different_chain_ids() {
        let (dev, _) = dev_genesis();
        let mut other = ValidatorSetKeys::dev_derived();
        let replacement = crate::validator_keys::validator_keypair(0).public.clone();
        let mut bytes = replacement.0;
        bytes[0] ^= 1;
        other = ValidatorSetKeys::new(
            std::array::from_fn::<_, VALIDATOR_COUNT, _>(|i| {
                if i == 0 {
                    qubit_crypto::DsaPublicKey(bytes)
                } else {
                    other.dsa(i as u8).clone()
                }
            }),
            std::array::from_fn::<_, VALIDATOR_COUNT, _>(|i| other.kem(i as u8).clone()),
        );
        assert_ne!(dev.chain_id(), StateMachine::new(other).chain_id());
    }

    fn signed_vote(vote: Vote) -> SignedVote {
        let sig = validator_keypair(vote.validator)
            .sign(&vote_signing_bytes(&crate::genesis::dev_chain_id(), &vote))
            .0;
        SignedVote {
            vote,
            signature: sig,
        }
    }

    /// Build a valid commit certificate for `block` from the given precommitters.
    fn commit_cert(block: &Block, present: &[ValidatorId]) -> (ValidatorBitmap, Vec<SignedVote>) {
        let proposal_hash = block.proposal_hash();
        let mut mask = ValidatorBitmap::empty(VALIDATOR_COUNT);
        let mut certificate = Vec::new();
        for &vid in present {
            let vote = Vote {
                vote_type: VoteType::Precommit,
                height: block.header.height,
                round: 0,
                block_hash: proposal_hash,
                validator: vid,
            };
            certificate.push(signed_vote(vote));
            mask.set(vid as usize);
        }
        (mask, certificate)
    }

    /// A minimal non-genesis block on top of `prev` with a valid certificate.
    fn block_with_cert(sm: &StateMachine, prev: &Block, present: &[ValidatorId]) -> Block {
        let mut block = Block {
            header: crate::block::BlockHeader {
                protocol_version: 1,
                height: prev.header.height + 1,
                prev_hash: prev.hash(),
                state_root: [0u8; 32],
                proposer: 1,
                timestamp: prev.header.height + 1,
            },
            transactions: Vec::new(),
            evidence: Vec::new(),
            // The parent's finality proof rides in this block; it decides the
            // downtime accounting. Genesis has none.
            last_commit_precommits: if prev.header.height >= 1 {
                prev.commit_precommits.clone()
            } else {
                Vec::new()
            },
            commit_participants: ValidatorBitmap::default(),
            commit_precommits: Vec::new(),
        };
        block.header.state_root = sm.preview_state_root_after_proposal(&block).unwrap();
        let (mask, certificate) = commit_cert(&block, present);
        block.commit_participants = mask;
        block.commit_precommits = certificate;
        block
    }

    /// A block that carries a valid transfer but claims the wrong state root.
    fn block_with_transfer_and_bad_root(sm: &StateMachine, prev: &Block) -> Block {
        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx = signed_transfer(&sender, recipient, 500, 0);
        let mut block = block_with_cert(sm, prev, &[0, 1, 2, 3]);
        block.transactions = vec![tx];
        block.header.state_root = [9u8; 32];
        // The certificate signs the block hash, so it has to be redone.
        let (mask, certificate) = commit_cert(&block, &[0, 1, 2, 3]);
        block.commit_participants = mask;
        block.commit_precommits = certificate;
        block
    }

    #[test]
    fn a_transfer_that_would_overflow_the_recipient_is_refused() {
        let (mut sm, _) = dev_genesis();
        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        sm.insert_account(recipient, Account::new(Amount::MAX));
        let tx = signed_transfer(&sender, recipient, 1, 0);
        assert_eq!(
            sm.validate_transaction(&tx, sm.tx_context(1)),
            Err(CoreError::Overflow)
        );
        let before = sm.state_root();
        assert_eq!(
            sm.apply_transaction(&tx, sm.tx_context(1)),
            Err(CoreError::Overflow)
        );
        assert_eq!(sm.state_root(), before);
    }

    #[test]
    fn an_account_at_the_last_nonce_cannot_send_again() {
        let (mut sm, _) = dev_genesis();
        let sender = dev_keypair(0);
        let sender_addr = Address::from_public_key(&sender.public.0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let mut acct = Account::new(10);
        acct.nonce = u64::MAX;
        sm.insert_account(sender_addr, acct);
        let tx = signed_transfer(&sender, recipient, 1, u64::MAX);
        assert_eq!(
            sm.validate_transaction(&tx, sm.tx_context(1)),
            Err(CoreError::Overflow)
        );
    }

    #[test]
    fn a_transfer_to_oneself_keeps_the_balance() {
        let (mut sm, _) = dev_genesis();
        let sender = dev_keypair(0);
        let me = Address::from_public_key(&sender.public.0);
        let before = sm.account(&me).unwrap().balance;
        let tx = signed_transfer(&sender, me, 500, 0);
        assert!(sm.apply_transaction(&tx, sm.tx_context(1)).is_ok());
        assert_eq!(sm.account(&me).unwrap().balance, before);
        assert_eq!(sm.account(&me).unwrap().nonce, 1);
    }

    #[test]
    fn a_block_with_too_many_transactions_is_rejected() {
        let (sm, genesis) = dev_genesis();
        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        let tx = signed_transfer(
            &dev_keypair(0),
            Address::from_public_key(&dev_keypair(1).public.0),
            1,
            0,
        );
        block.transactions = vec![tx; crate::block::MAX_TRANSACTIONS_PER_BLOCK + 1];
        let mut sm = sm;
        assert!(matches!(
            sm.apply_block(&block),
            Err(CoreError::TooManyTransactions { .. })
        ));
    }

    #[test]
    fn a_rejected_block_leaves_the_state_exactly_as_it_was() {
        let (mut sm, genesis) = dev_genesis();
        let before_root = sm.state_root();
        let sender = Address::from_public_key(&dev_keypair(0).public.0);
        let balance_before = sm.account(&sender).unwrap().balance;
        let block = block_with_transfer_and_bad_root(&sm, &genesis);

        assert!(matches!(
            sm.apply_block(&block),
            Err(CoreError::InvalidStateRoot { .. })
        ));
        assert_eq!(
            sm.state_root(),
            before_root,
            "a failed block changed the state"
        );
        assert_eq!(sm.account(&sender).unwrap().balance, balance_before);
        assert_eq!(sm.account(&sender).unwrap().nonce, 0);
    }

    #[test]
    fn a_block_with_a_failing_second_transaction_changes_nothing() {
        let (mut sm, genesis) = dev_genesis();
        let before_root = sm.state_root();
        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let good = signed_transfer(&sender, recipient, 500, 0);
        let replayed = signed_transfer(&sender, recipient, 500, 0); // nonce 0 again
        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        block.transactions = vec![good, replayed];
        let (mask, certificate) = commit_cert(&block, &[0, 1, 2, 3]);
        block.commit_participants = mask;
        block.commit_precommits = certificate;

        assert!(sm.apply_block(&block).is_err());
        assert_eq!(
            sm.state_root(),
            before_root,
            "the first transfer leaked through"
        );
    }

    #[test]
    fn a_block_with_the_wrong_protocol_version_is_rejected() {
        let (mut sm, genesis) = dev_genesis();
        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        block.header.protocol_version = 7;
        assert!(matches!(
            sm.apply_block(&block),
            Err(CoreError::WrongProtocolVersion {
                height: 1,
                expected: 1,
                got: 7
            })
        ));
    }

    #[test]
    fn a_block_under_the_scheduled_version_is_accepted() {
        let (mut sm, genesis) = dev_genesis();
        let block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        assert_eq!(block.header.protocol_version, sm.protocol_version_at(1));
        assert!(sm.apply_block(&block).is_ok());
    }

    #[test]
    fn a_build_refuses_blocks_from_a_version_it_does_not_implement() {
        use crate::protocol::{ProtocolSchedule, SUPPORTED_PROTOCOL_VERSION};
        let next = SUPPORTED_PROTOCOL_VERSION + 1;
        let (sm, genesis) = dev_genesis();
        // Built under the default rules; only the checking node has the schedule.
        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        block.header.protocol_version = next;
        let mut sm =
            sm.with_protocol_schedule(ProtocolSchedule::new(vec![(0, 1), (1, next)]).unwrap());
        assert!(matches!(
            sm.apply_block(&block),
            Err(CoreError::UpgradeRequired { height: 1, .. })
        ));
        assert!(!sm.supports_height(1));
    }

    #[test]
    fn transfer_updates_balances_and_nonce() {
        let (mut sm, _) = dev_genesis();
        let sender_kp = dev_keypair(0);
        let recipient_kp = dev_keypair(1);
        let sender = Address::from_public_key(&sender_kp.public.0);
        let recipient = Address::from_public_key(&recipient_kp.public.0);

        let tx = signed_transfer(&sender_kp, recipient, 500, 0);
        sm.apply_transaction(&tx, sm.tx_context(1)).unwrap();

        assert_eq!(
            sm.account(&sender).unwrap().balance,
            DEV_GENESIS_BALANCE - 500
        );
        assert_eq!(sm.account(&sender).unwrap().nonce, 1);
        assert_eq!(
            sm.account(&recipient).unwrap().balance,
            DEV_GENESIS_BALANCE + 500
        );
    }

    #[test]
    fn equivocation_evidence_in_block_slashes_once() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        let vote_a = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: [1u8; 32],
            validator: 2,
        };
        let vote_b = Vote {
            block_hash: [2u8; 32],
            ..vote_a
        };
        let evidence = EquivocationEvidence {
            signer: crate::validator_keys::validator_public_key(2).0,
            vote_a: signed_vote(vote_a),
            vote_b: signed_vote(vote_b),
        };

        let state_root = {
            let mut preview = genesis.clone();
            preview.header.height = 1;
            preview.header.prev_hash = genesis.hash();
            preview.evidence = vec![evidence.clone()];
            sm.preview_state_root_after_proposal(&preview).unwrap()
        };

        let mut block = Block {
            header: crate::block::BlockHeader {
                protocol_version: 1,
                height: 1,
                prev_hash: genesis.hash(),
                state_root,
                proposer: 1,
                timestamp: 1,
            },
            transactions: Vec::new(),
            evidence: vec![evidence.clone()],
            last_commit_precommits: Vec::new(),
            commit_participants: ValidatorBitmap::default(),
            commit_precommits: Vec::new(),
        };
        // Certificate uses validators 0,1,3 (the ceil(2/3*4)=3 floor). Validator
        // 2 is the equivocator being slashed here; excluding it keeps every
        // certified validator active on BOTH applications, so the second apply
        // reaches the evidence-replay guard rather than failing certificate
        // verification because validator 2 became inactive after slashing.
        let (mask, certificate) = commit_cert(&block, &[0, 1, 3]);
        block.commit_participants = mask;
        block.commit_precommits = certificate;

        sm.apply_block(&block).unwrap();
        assert_eq!(sm.validator_bonded_stake(2).unwrap(), 0);

        let err = sm.apply_block(&block).unwrap_err();
        assert!(matches!(err, CoreError::EvidenceReplay { .. }));
    }

    #[test]
    fn downtime_slashes_after_consecutive_absent_blocks() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        // Slashing decisions read the counter accumulated by PRIOR blocks, so the
        // slash lands on the (threshold + 1)-th absent block. A block accounts for
        // its PARENT's commit and height 1's parent is genesis, so counting starts
        // one block later than the blocks themselves.
        let mut prev = genesis;
        for _ in 0..=DEV_DOWNTIME_WINDOW_BLOCKS + 1 {
            // Validator 0 absent from every block; 1,2,3 form the quorum.
            let block = block_with_cert(&sm, &prev, &[1, 2, 3]);
            sm.apply_block(&block).unwrap();
            prev = block;
        }

        let bonded = sm.validator_bonded_stake(0).unwrap();
        assert!(
            bonded < DEV_TESTNET_BOND_AMOUNT,
            "validator 0 should be downtime-slashed after sustained absence"
        );
        assert_eq!(
            sm.validator_bonded_stake(1).unwrap(),
            DEV_TESTNET_BOND_AMOUNT
        );
    }

    // ---- commit-certificate verification (byzantine proposer) ----

    /// A proposer marking an honest, participating validator ABSENT (dropping it
    /// from both the bitmask and the certificate) does not by itself invalidate
    /// the block — but it CANNOT mark that validator absent while keeping a
    /// signature that proves presence, and it cannot mark anyone present without
    /// a signature. The next four tests prove each tamper is rejected.

    #[test]
    fn rejects_participant_claimed_without_signature() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        // Honest certificate from 1,2,3; then the proposer flips validator 0's
        // bit ON without providing a matching precommit.
        let mut block = block_with_cert(&sm, &genesis, &[1, 2, 3]);
        block.commit_participants.set(0);

        let err = sm.apply_block(&block).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidCommitCertificate(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_certified_validator_marked_absent() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        // Certificate proves 0,1,2,3 precommitted, but the proposer clears
        // validator 0's participation bit to frame it for downtime.
        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        block.commit_participants.clear(0);

        let err = sm.apply_block(&block).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidCommitCertificate(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_forged_precommit_signature() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        // Corrupt validator 0's signature bytes; bit stays set.
        block.commit_precommits[0].signature[0] ^= 0xFF;

        let err = sm.apply_block(&block).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidCommitCertificate(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_certificate_below_supermajority_floor() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        // Only two precommits for a 4-validator set: below the ceil(2/3*4)=3 floor.
        let block = block_with_cert(&sm, &genesis, &[1, 2]);

        let err = sm.apply_block(&block).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidCommitCertificate(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_precommit_for_wrong_proposal_hash() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();

        let mut block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        // Re-sign validator 3's precommit over a different block hash.
        let bad = Vote {
            vote_type: VoteType::Precommit,
            height: block.header.height,
            round: 0,
            block_hash: [0xAB; 32],
            validator: 3,
        };
        block.commit_precommits[3] = signed_vote(bad);

        let err = sm.apply_block(&block).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidCommitCertificate(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn accepts_valid_full_certificate() {
        let (mut sm, genesis) = dev_genesis();
        sm.apply_block(&genesis).unwrap();
        let block = block_with_cert(&sm, &genesis, &[0, 1, 2, 3]);
        sm.apply_block(&block).unwrap();
    }
}
