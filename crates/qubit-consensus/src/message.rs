use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::CoreError;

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
pub struct Proposal {
    pub height: u64,
    pub round: u32,
    pub proposer: ValidatorId,
    pub block: Block,
}

impl Encode for Proposal {
    fn encode(&self, out: &mut Vec<u8>) {
        self.height.encode(out);
        self.round.encode(out);
        self.proposer.encode(out);
        self.block.encode(out);
    }
}

impl Decode for Proposal {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (height, mut off) = u64::decode(buf)?;
        let (round, n) = u32::decode(&buf[off..])?;
        off += n;
        let (proposer, n) = ValidatorId::decode(&buf[off..])?;
        off += n;
        let (block, n) = Block::decode(&buf[off..])?;
        off += n;
        Ok((
            Proposal {
                height,
                round,
                proposer,
                block,
            },
            off,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusMessage {
    Proposal(Proposal),
    Vote(Vote),
}

impl Encode for ConsensusMessage {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            ConsensusMessage::Proposal(p) => {
                out.push(0);
                p.encode(out);
            }
            ConsensusMessage::Vote(v) => {
                out.push(1);
                v.encode(out);
            }
        }
    }
}

impl Decode for ConsensusMessage {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (tag, off) = u8::decode(buf)?;
        match tag {
            0 => {
                let (proposal, n) = Proposal::decode(&buf[off..])?;
                Ok((ConsensusMessage::Proposal(proposal), 1 + n))
            }
            1 => {
                let (vote, n) = Vote::decode(&buf[off..])?;
                Ok((ConsensusMessage::Vote(vote), 1 + n))
            }
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_core::dev_genesis;

    #[test]
    fn message_roundtrip() {
        let (_, genesis) = dev_genesis();
        let msg = ConsensusMessage::Proposal(Proposal {
            height: 1,
            round: 0,
            proposer: 0,
            block: genesis,
        });
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        let (decoded, _) = ConsensusMessage::decode(&buf).unwrap();
        assert_eq!(decoded, msg);
    }
}
