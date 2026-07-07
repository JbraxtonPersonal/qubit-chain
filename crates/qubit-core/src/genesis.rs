use qubit_crypto::DsaKeypair;

use crate::account::{Account, Address};
use crate::block::{Block, BlockHeader};
use crate::state::StateMachine;

pub const DEV_ACCOUNT_COUNT: usize = 8;
pub const DEV_GENESIS_BALANCE: u64 = 1_000_000;

/// Deterministic dev keypair: seed is `[index; 32]`.
pub fn dev_keypair(index: u8) -> DsaKeypair {
    DsaKeypair::from_seed([index; 32])
}

/// Dev genesis state: 8 accounts (seeds 0..7) each with 1_000_000 balance.
pub fn dev_genesis() -> (StateMachine, Block) {
    let mut state = StateMachine::new();
    for i in 0..DEV_ACCOUNT_COUNT as u8 {
        let kp = dev_keypair(i);
        let addr = Address::from_public_key(&kp.public.0);
        state.insert_account(addr, Account::new(DEV_GENESIS_BALANCE));
    }

    let state_root = state.state_root();
    let block = Block {
        header: BlockHeader {
            height: 0,
            prev_hash: [0u8; 32],
            state_root,
            proposer: 0,
            timestamp: 1,
        },
        transactions: Vec::new(),
    };

    (state, block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_genesis_funds_eight_accounts() {
        let (state, block) = dev_genesis();
        assert_eq!(block.header.height, 0);
        for i in 0..DEV_ACCOUNT_COUNT as u8 {
            let kp = dev_keypair(i);
            let addr = Address::from_public_key(&kp.public.0);
            assert_eq!(
                state.account(&addr).unwrap().balance,
                DEV_GENESIS_BALANCE
            );
        }
    }
}
