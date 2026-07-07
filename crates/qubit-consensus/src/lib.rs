//! BFT consensus with 4 fixed validators, round-robin proposer, and >2/3 quorum.

pub mod engine;
pub mod keys;
pub mod message;
pub mod signing;
pub mod validator;

pub use engine::{ConsensusEngine, ConsensusEvent, ConsensusStep};
pub use signing::{sign_proposal, sign_vote, verify_proposal, verify_vote};
pub use keys::{validator_keypair, validator_public_key};
pub use message::{ConsensusMessage, SignedProposal, SignedVote, Vote, VoteType};
pub use validator::{ValidatorId, ValidatorSet, VALIDATOR_COUNT, QUORUM};
