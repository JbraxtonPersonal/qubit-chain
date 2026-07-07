//! Consensus vote types shared between blocks, evidence, and the consensus layer.

use qubit_crypto::DSA_SIG_LEN;

use crate::codec::{Decode, Encode};
use crate::error::CoreError;
use crate::validator::ValidatorId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteType {
    Prevote = 0,
    Precommit = 1,
}

impl Encode for VoteType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl Decode for VoteType {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (v, n) = u8::decode(buf)?;
        match v {
            0 => Ok((VoteType::Prevote, n)),
            1 => Ok((VoteType::Precommit, n)),
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

/// Unsigned vote payload — must be ML-DSA signed before broadcast or inclusion in evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub vote_type: VoteType,
    pub height: u64,
    pub round: u32,
    pub block_hash: [u8; 32],
    pub validator: ValidatorId,
}

impl Encode for Vote {
    fn encode(&self, out: &mut Vec<u8>) {
        self.vote_type.encode(out);
        self.height.encode(out);
        self.round.encode(out);
        self.block_hash.encode(out);
        self.validator.encode(out);
    }
}

impl Decode for Vote {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (vote_type, mut off) = VoteType::decode(buf)?;
        let (height, n) = u64::decode(&buf[off..])?;
        off += n;
        let (round, n) = u32::decode(&buf[off..])?;
        off += n;
        let (block_hash, n) = <[u8; 32]>::decode(&buf[off..])?;
        off += n;
        let (validator, n) = ValidatorId::decode(&buf[off..])?;
        off += n;
        Ok((
            Vote {
                vote_type,
                height,
                round,
                block_hash,
                validator,
            },
            off,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedVote {
    pub vote: Vote,
    pub signature: [u8; DSA_SIG_LEN],
}

impl Encode for SignedVote {
    fn encode(&self, out: &mut Vec<u8>) {
        self.vote.encode(out);
        self.signature.encode(out);
    }
}

impl Decode for SignedVote {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (vote, mut off) = Vote::decode(buf)?;
        let (signature, n) = <[u8; DSA_SIG_LEN]>::decode(&buf[off..])?;
        off += n;
        Ok((SignedVote { vote, signature }, off))
    }
}
