use qubit_crypto::hash256;

use crate::codec::{Decode, Encode};
use crate::CoreError;
use crate::transaction::SignedTransaction;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub proposer: u8,
    pub timestamp: u64,
}

impl BlockHeader {
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        hash256(&buf)
    }
}

impl Encode for BlockHeader {
    fn encode(&self, out: &mut Vec<u8>) {
        self.height.encode(out);
        self.prev_hash.encode(out);
        self.state_root.encode(out);
        self.proposer.encode(out);
        self.timestamp.encode(out);
    }
}

impl Decode for BlockHeader {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (height, mut off) = u64::decode(buf)?;
        let (prev_hash, n) = <[u8; 32]>::decode(&buf[off..])?;
        off += n;
        let (state_root, n) = <[u8; 32]>::decode(&buf[off..])?;
        off += n;
        let (proposer, n) = u8::decode(&buf[off..])?;
        off += n;
        let (timestamp, n) = u64::decode(&buf[off..])?;
        off += n;
        Ok((
            BlockHeader {
                height,
                prev_hash,
                state_root,
                proposer,
                timestamp,
            },
            off,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<SignedTransaction>,
}

impl Block {
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        hash256(&buf)
    }
}

impl Encode for Block {
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        encode_signed_tx_list(&self.transactions, out);
    }
}

fn encode_signed_tx_list(txs: &[SignedTransaction], out: &mut Vec<u8>) {
    (txs.len() as u32).encode(out);
    for tx in txs {
        tx.encode(out);
    }
}

fn decode_signed_tx_list(buf: &[u8]) -> Result<(Vec<SignedTransaction>, usize), CoreError> {
    let (len, mut off) = u32::decode(buf)?;
    let mut items = Vec::with_capacity(len as usize);
    for _ in 0..len {
        let (item, n) = SignedTransaction::decode(&buf[off..])?;
        off += n;
        items.push(item);
    }
    Ok((items, off))
}

impl Decode for Block {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (header, mut off) = BlockHeader::decode(buf)?;
        let (transactions, n) = decode_signed_tx_list(&buf[off..])?;
        off += n;
        Ok((Block { header, transactions }, off))
    }
}

#[derive(Clone, Debug)]
pub struct GenesisConfig {
    pub chain_id: [u8; 32],
    pub timestamp: u64,
}

impl GenesisConfig {
    pub fn genesis_block(&self) -> Block {
        Block {
            header: BlockHeader {
                height: 0,
                prev_hash: [0u8; 32],
                state_root: [0u8; 32],
                proposer: 0,
                timestamp: self.timestamp,
            },
            transactions: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_codec_roundtrip() {
        let block = GenesisConfig {
            chain_id: [1u8; 32],
            timestamp: 1,
        }
        .genesis_block();
        let mut buf = Vec::new();
        block.encode(&mut buf);
        let (decoded, _) = Block::decode(&buf).unwrap();
        assert_eq!(decoded, block);
    }
}
