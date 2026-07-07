//! Core blockchain types: accounts, transactions, blocks, and state machine.

pub mod account;
pub mod block;
pub mod codec;
pub mod error;
pub mod genesis;
pub mod state;
pub mod transaction;

pub use account::{Account, AccountId, Address, ADDRESS_LEN};
pub use block::{Block, BlockHeader, GenesisConfig};
pub use codec::{Decode, Encode};
pub use error::CoreError;
pub use genesis::{dev_genesis, dev_keypair, DEV_ACCOUNT_COUNT, DEV_GENESIS_BALANCE};
pub use state::StateMachine;
pub use transaction::{SignedTransaction, Transaction};
