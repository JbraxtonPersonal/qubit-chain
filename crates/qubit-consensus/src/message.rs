use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::CoreError;
use qubit_crypto::DSA_SIG_LEN;

use crate::signing;
use crate::validator::ValidatorId;

pub use qubit_core::{SignedVote, Vote, VoteType};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedProposal {
    pub height: u64,
    pub round: u32,
    pub proposer: ValidatorId,
    pub block: Block,
    pub signature: [u8; DSA_SIG_LEN],
}

impl SignedProposal {
    pub fn verify(&self, chain_id: &[u8; 32], set: &qubit_core::ValidatorSetKeys) -> bool {
        signing::verify_proposal(chain_id, set, self)
    }
}

impl Encode for SignedProposal {
    fn encode(&self, out: &mut Vec<u8>) {
        self.height.encode(out);
        self.round.encode(out);
        self.proposer.encode(out);
        self.block.encode(out);
        self.signature.encode(out);
    }
}

impl Decode for SignedProposal {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (height, mut off) = u64::decode(buf)?;
        let (round, n) = u32::decode(&buf[off..])?;
        off += n;
        let (proposer, n) = ValidatorId::decode(&buf[off..])?;
        off += n;
        let (block, n) = Block::decode(&buf[off..])?;
        off += n;
        let (signature, n) = <[u8; DSA_SIG_LEN]>::decode(&buf[off..])?;
        off += n;
        Ok((
            SignedProposal {
                height,
                round,
                proposer,
                block,
                signature,
            },
            off,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusMessage {
    Proposal(SignedProposal),
    Vote(SignedVote),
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
                let (proposal, n) = SignedProposal::decode(&buf[off..])?;
                Ok((ConsensusMessage::Proposal(proposal), 1 + n))
            }
            1 => {
                let (vote, n) = SignedVote::decode(&buf[off..])?;
                Ok((ConsensusMessage::Vote(vote), 1 + n))
            }
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign_proposal;
    use crate::validator_keypair;
    use qubit_core::dev_genesis;

    #[test]
    fn signed_message_roundtrip() {
        let (_, genesis) = dev_genesis();
        let mut block = genesis.clone();
        block.header.height = 1;
        block.header.proposer = 1;
        let sig = sign_proposal(
            &qubit_core::dev_chain_id(),
            1,
            0,
            1,
            &block.proposal_hash(),
            &validator_keypair(1),
        );
        let msg = ConsensusMessage::Proposal(SignedProposal {
            height: 1,
            round: 0,
            proposer: 1,
            block,
            signature: sig,
        });
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        let (decoded, _) = ConsensusMessage::decode(&buf).unwrap();
        assert_eq!(decoded, msg);
        if let ConsensusMessage::Proposal(p) = decoded {
            assert!(p.verify(
                &qubit_core::dev_chain_id(),
                &qubit_core::ValidatorSetKeys::dev_derived()
            ));
        }
    }
}
