use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use qubit_consensus::message::ConsensusMessage;
use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::transaction::SignedTransaction;
use qubit_core::CoreError;

use crate::identity::{PeerId, PeerInfo};
use crate::node_identity::NodeId;

/// Upper bound on peers advertised in a single exchange message, so a decoder
/// cannot be forced into a huge allocation by a malicious length prefix. The
/// receiver additionally rate-limits how many *new* peers it accepts.
const MAX_PEER_ANNOUNCE_ENTRIES: u16 = 4096;

const IP_TAG_V4: u8 = 4;
const IP_TAG_V6: u8 = 6;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkMessage {
    Consensus(ConsensusMessage),
    Transaction(SignedTransaction),
    Finalized(Block),
    Ping,
    Pong,
    /// Peer-exchange: a sender's known dialable peers (including itself).
    PeerAnnounce(Vec<PeerInfo>),
}

fn encode_socket_addr(addr: &SocketAddr, out: &mut Vec<u8>) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(IP_TAG_V4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(IP_TAG_V6);
            out.extend_from_slice(&ip.octets());
        }
    }
    addr.port().encode(out);
}

fn decode_socket_addr(buf: &[u8]) -> Result<(SocketAddr, usize), CoreError> {
    let (tag, mut off) = u8::decode(buf)?;
    let ip = match tag {
        IP_TAG_V4 => {
            let (octets, n) = <[u8; 4]>::decode(&buf[off..])?;
            off += n;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        IP_TAG_V6 => {
            let (octets, n) = <[u8; 16]>::decode(&buf[off..])?;
            off += n;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err(CoreError::InvalidEncoding),
    };
    let (port, n) = u16::decode(&buf[off..])?;
    off += n;
    Ok((SocketAddr::new(ip, port), off))
}

impl Encode for PeerInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self.id.node_id().as_bytes()).encode(out);
        encode_socket_addr(&self.addr, out);
    }
}

impl Decode for PeerInfo {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (id, mut off) = <[u8; 32]>::decode(buf)?;
        let (addr, n) = decode_socket_addr(&buf[off..])?;
        off += n;
        Ok((
            PeerInfo::new(PeerId::from_node(NodeId::from_bytes(id)), addr),
            off,
        ))
    }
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
            NetworkMessage::PeerAnnounce(peers) => {
                out.push(5);
                let count = peers.len().min(MAX_PEER_ANNOUNCE_ENTRIES as usize) as u16;
                count.encode(out);
                for peer in peers.iter().take(count as usize) {
                    peer.encode(out);
                }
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
            5 => {
                let (count, mut n) = u16::decode(&buf[off..])?;
                if count > MAX_PEER_ANNOUNCE_ENTRIES {
                    return Err(CoreError::InvalidEncoding);
                }
                let mut peers = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let (peer, m) = PeerInfo::decode(&buf[off + n..])?;
                    n += m;
                    peers.push(peer);
                }
                Ok((NetworkMessage::PeerAnnounce(peers), 1 + n))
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
        let sig = sign_proposal(
            &qubit_core::dev_chain_id(),
            1,
            0,
            0,
            &block.proposal_hash(),
            &validator_keypair(0),
        );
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
