//! Consensus vote types shared between blocks, evidence, and the consensus layer.

use qubit_crypto::DSA_SIG_LEN;

use crate::codec::{Decode, Encode};
use crate::error::CoreError;
use crate::validator::ValidatorId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

/// The identity of one signing decision: a validator may sign at most one value
/// for each `(height, round, vote type)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoteSlot {
    pub height: u64,
    pub round: u32,
    pub vote_type: VoteType,
}

impl VoteSlot {
    /// Sortable storage key: height, then round, then type, so a range scan
    /// over heights is contiguous and pruning a finished height is one range.
    pub fn to_key(self) -> u128 {
        (u128::from(self.height) << 40) | (u128::from(self.round) << 8) | self.vote_type as u128
    }

    pub fn from_key(key: u128) -> Option<Self> {
        let vote_type = match (key & 0xff) as u8 {
            0 => VoteType::Prevote,
            1 => VoteType::Precommit,
            _ => return None,
        };
        Some(Self {
            height: u64::try_from(key >> 40).ok()?,
            round: ((key >> 8) & 0xffff_ffff) as u32,
            vote_type,
        })
    }

    /// Largest key belonging to `height`; everything at or below it is finished.
    pub fn last_key_of_height(height: u64) -> u128 {
        ((u128::from(height) + 1) << 40) - 1
    }
}

/// What a validator committed to for a slot. It is written to disk before the
/// vote is signed, so neither a restart nor a re-entered round can ever produce
/// a second, different vote for the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteRecord {
    pub slot: VoteSlot,
    pub block_hash: [u8; 32],
}

/// What a proposer committed to for a round: the one block it signed a
/// proposal for. Kept like a vote record, for the same reason: a restart must
/// not let it sign a different proposal for a round it already proposed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalRecord {
    pub height: u64,
    pub round: u32,
    pub block_hash: [u8; 32],
}

impl ProposalRecord {
    /// Journal key. Shares the vote key layout (height, then round, then a
    /// kind byte) with kind 2, which no vote type uses, so the same pruning by
    /// height covers both.
    pub fn key(height: u64, round: u32) -> u128 {
        (u128::from(height) << 40) | (u128::from(round) << 8) | PROPOSAL_KIND
    }

    pub fn from_key(key: u128, block_hash: [u8; 32]) -> Option<Self> {
        if key & 0xff != PROPOSAL_KIND {
            return None;
        }
        Some(Self {
            height: u64::try_from(key >> 40).ok()?,
            round: ((key >> 8) & 0xffff_ffff) as u32,
            block_hash,
        })
    }

    /// Whether a journal key is a proposal's rather than a vote's.
    pub fn is_proposal_key(key: u128) -> bool {
        key & 0xff == PROPOSAL_KIND
    }
}

const PROPOSAL_KIND: u128 = 2;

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

#[cfg(test)]
mod slot_tests {
    use super::*;

    #[test]
    fn slot_key_round_trips() {
        for (height, round, vote_type) in [
            (0, 0, VoteType::Prevote),
            (1, 7, VoteType::Precommit),
            (u64::MAX, u32::MAX, VoteType::Precommit),
        ] {
            let slot = VoteSlot {
                height,
                round,
                vote_type,
            };
            assert_eq!(VoteSlot::from_key(slot.to_key()), Some(slot));
        }
    }

    #[test]
    fn keys_sort_by_height_then_round() {
        let k = |height, round| {
            VoteSlot {
                height,
                round,
                vote_type: VoteType::Prevote,
            }
            .to_key()
        };
        assert!(k(1, 9) < k(2, 0));
        assert!(k(2, 0) < k(2, 1));
        assert!(k(5, 3) <= VoteSlot::last_key_of_height(5));
        assert!(VoteSlot::last_key_of_height(5) < k(6, 0));
    }

    #[test]
    fn unknown_vote_type_in_key_is_rejected() {
        assert_eq!(VoteSlot::from_key(7), None);
    }
}
