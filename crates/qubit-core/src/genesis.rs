use qubit_crypto::DsaKeypair;

use crate::account::{Account, Address, Amount};
use crate::bitmap::ValidatorBitmap;
use crate::block::{Block, BlockHeader};
use crate::state::StateMachine;
use crate::validator::{ValidatorId, DEV_TESTNET_BOND_AMOUNT};
use crate::validator_set::ValidatorSetKeys;

pub const DEV_ACCOUNT_COUNT: usize = 8;
pub const DEV_GENESIS_BALANCE: Amount = 1_000_000;

/// Deterministic dev keypair: seed is `[index; 32]`.
pub fn dev_keypair(index: u8) -> DsaKeypair {
    DsaKeypair::from_seed([index; 32])
}

/// Dev genesis with deterministic validator keys (`ValidatorSetKeys::dev_derived`).
/// Chain id of the built-in dev network, for wallets and tests that sign
/// transactions for it.
pub fn dev_chain_id() -> [u8; 32] {
    *dev_genesis().0.chain_id()
}

pub fn dev_genesis() -> (StateMachine, Block) {
    genesis(&ValidatorSetKeys::dev_derived())
}

/// Build genesis for the given validator set with the eight well-known dev
/// accounts funded. Their secret keys are derived from `[index; 32]`, so anyone
/// can spend them: only ever use this for dev/CI networks.
pub fn genesis(validator_set: &ValidatorSetKeys) -> (StateMachine, Block) {
    genesis_with_accounts(validator_set, &dev_accounts())
}

/// The eight well-known funded dev accounts (public keys, so dev/CI only).
pub fn dev_accounts() -> Vec<(Address, Amount)> {
    (0..DEV_ACCOUNT_COUNT as u8)
        .map(|i| {
            let kp = dev_keypair(i);
            (Address::from_public_key(&kp.public.0), DEV_GENESIS_BALANCE)
        })
        .collect()
}

/// Build genesis for `validator_set` with exactly the given funded accounts.
///
/// A real network passes its own allocations (or none). It must not use the
/// dev accounts, because their keys are public.
pub fn genesis_with_accounts(
    validator_set: &ValidatorSetKeys,
    accounts: &[(Address, Amount)],
) -> (StateMachine, Block) {
    genesis_on(StateMachine::new(validator_set.clone()), accounts)
}

/// Like [`genesis_with_accounts`] but on a state the caller has already
/// configured (a protocol schedule, staking numbers). The validator set is the
/// one the state was built with.
pub fn genesis_on(
    mut state: StateMachine,
    accounts: &[(Address, Amount)],
) -> (StateMachine, Block) {
    let validator_set = state.validator_set().clone();
    for vid in 0..validator_set.len() {
        let _ = state.set_validator_bonded_stake(vid as ValidatorId, DEV_TESTNET_BOND_AMOUNT);
    }

    for (addr, balance) in accounts {
        state.insert_account(*addr, Account::new(*balance));
    }

    let block = genesis_block(&state);
    (state, block)
}

/// The height-0 block committing to `state` exactly as it is, including its
/// protocol schedule and chain identity. Use it again after changing the
/// state of a freshly built genesis, so the block still matches it.
pub fn genesis_block(state: &StateMachine) -> Block {
    // The root is of the state after the genesis block is applied, which for a
    // network that starts directly on staking includes the handover of the
    // fixed validators to the open set.
    let mut applied = state.clone();
    applied.settle_genesis();
    let state_root = applied.state_root();
    Block {
        header: BlockHeader {
            protocol_version: state.protocol_version_at(0),
            height: 0,
            prev_hash: [0u8; 32],
            state_root,
            proposer: 0,
            timestamp: 1,
        },
        transactions: Vec::new(),
        evidence: Vec::new(),
        last_commit_precommits: Vec::new(),
        commit_participants: ValidatorBitmap::default(),
        commit_precommits: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_with_no_accounts_funds_nobody() {
        let (state, block) = genesis_with_accounts(&ValidatorSetKeys::dev_derived(), &[]);
        assert_eq!(block.header.height, 0);
        for i in 0..DEV_ACCOUNT_COUNT as u8 {
            let addr = Address::from_public_key(&dev_keypair(i).public.0);
            assert!(
                state.account(&addr).map(|a| a.balance).unwrap_or(0) == 0,
                "dev account {i} must not be funded on a real network"
            );
        }
    }

    #[test]
    fn dev_genesis_funds_eight_accounts() {
        let (state, block) = dev_genesis();
        assert_eq!(block.header.height, 0);
        for i in 0..DEV_ACCOUNT_COUNT as u8 {
            let kp = dev_keypair(i);
            let addr = Address::from_public_key(&kp.public.0);
            assert_eq!(state.account(&addr).unwrap().balance, DEV_GENESIS_BALANCE);
        }
    }
}
