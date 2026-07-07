//! BFT consensus with 4 fixed validators, round-robin proposer, and >2/3 quorum.



pub mod engine;

pub mod message;

pub mod validator;



pub use engine::{ConsensusEngine, ConsensusEvent, ConsensusStep};

pub use message::{ConsensusMessage, Proposal, Vote, VoteType};

pub use validator::{ValidatorId, ValidatorSet, VALIDATOR_COUNT, QUORUM};

