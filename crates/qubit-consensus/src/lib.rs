//! BFT consensus with 4 fixed validators, round-robin proposer, and >2/3 quorum.

pub mod engine;
pub mod message;
pub mod signing;
pub mod validator;

pub use engine::{ConsensusEngine, ConsensusEvent, ConsensusStep, VoteJournal};
pub use signing::{sign_proposal, sign_vote, verify_proposal, verify_vote};
// Validator keys live in qubit-core (single source of truth); re-export the
// signing keys here so existing `qubit_consensus::validator_keypair` paths hold.
pub use message::{ConsensusMessage, SignedProposal, SignedVote, Vote, VoteType};
pub use qubit_core::validator_keys::{validator_keypair, validator_public_key};
pub use validator::{skip_threshold, ValidatorId, ValidatorSet, VALIDATOR_COUNT};
