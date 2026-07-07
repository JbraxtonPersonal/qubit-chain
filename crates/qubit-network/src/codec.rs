use qubit_consensus::message::ConsensusMessage;
use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::transaction::SignedTransaction;
use qubit_core::CoreError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkMessage {
    Consensus(ConsensusMessage),
    Transaction(SignedTransaction),
    Finalized(Block),
    Ping,
    Pong,
}

impl Encode for NetworkMessage {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            NetworkMessage::Consensus(m) => {
                out.push(0);
                m.encode(out);
            }
            NetworkMessage::Transaction(tx) => {
                out.push(1);
                tx.encode(out);
            }
            NetworkMessage::Ping => out.push(2),
            NetworkMessage::Pong => out.push(3),
            NetworkMessage::Finalized(block) => {
                out.push(4);
                block.encode(out);
            }
        }
    }
}

impl Decode for NetworkMessage {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (tag, off) = u8::decode(buf)?;
        match tag {
            0 => {
                let (msg, n) = ConsensusMessage::decode(&buf[off..])?;
                Ok((NetworkMessage::Consensus(msg), 1 + n))
            }
            1 => {
                let (tx, n) = SignedTransaction::decode(&buf[off..])?;
                Ok((NetworkMessage::Transaction(tx), 1 + n))
            }
            2 => Ok((NetworkMessage::Ping, 1)),
            3 => Ok((NetworkMessage::Pong, 1)),
            4 => {
                let (block, n) = Block::decode(&buf[off..])?;
                Ok((NetworkMessage::Finalized(block), 1 + n))
            }
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

// Length-prefixed frame codec: u32 LE length || payload
pub fn encode_frame(msg: &NetworkMessage) -> Vec<u8> {
    let mut payload = Vec::new();
    msg.encode(&mut payload);
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

pub fn decode_frame(buf: &[u8]) -> Result<(NetworkMessage, usize), CoreError> {
    let (len, _) = u32::decode(buf)?;
    let total = 4 + len as usize;
    if buf.len() < total {
        return Err(CoreError::BufferTooShort);
    }
    let (msg, _) = NetworkMessage::decode(&buf[4..total])?;
    Ok((msg, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_consensus::message::{ConsensusMessage, SignedProposal};
    use qubit_consensus::{sign_proposal, validator_keypair};
    use qubit_core::dev_genesis;

    #[test]
    fn frame_roundtrip() {
        let (_, genesis) = dev_genesis();
        let mut block = genesis.clone();
        block.header.height = 1;
        block.header.proposer = 0;
        let sig = sign_proposal(1, 0, 0, &block.proposal_hash(), &validator_keypair(0));
        let msg = NetworkMessage::Consensus(ConsensusMessage::Proposal(SignedProposal {
            height: 1,
            round: 0,
            proposer: 0,
            block,
            signature: sig,
        }));
        let frame = encode_frame(&msg);
        let (decoded, _) = decode_frame(&frame).unwrap();
        assert_eq!(decoded, msg);
    }
}
