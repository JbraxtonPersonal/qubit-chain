use qubit_crypto::hash256;

use crate::codec::{Decode, Encode};
use crate::consensus_vote::SignedVote;
use crate::evidence::EquivocationEvidence;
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
    /// Equivocation evidence applied deterministically during block processing.
    pub evidence: Vec<EquivocationEvidence>,
    /// Bit `i` set when validator `i` precommitted for this block at finalize.
    /// Filled at finalize time; not part of the proposal vote hash. MUST be
    /// backed by `commit_precommits` — verified during block processing.
    pub commit_participants: u8,
    /// Signed precommit certificate justifying `commit_participants`. Each vote
    /// is a Precommit for this block's `proposal_hash`. This makes participation
    /// independently verifiable by any node (including catch-up nodes) rather
    /// than a trusted claim from the proposer. Filled at finalize time.
    pub commit_precommits: Vec<SignedVote>,
}

impl Block {
    /// Hash of the proposal body used for prevote/precommit voting.
    ///
    /// Deliberately excludes finalize-time commit metadata (`commit_participants`
    /// and `commit_precommits`) because precommits sign this hash — including
    /// them would be circular.
    pub fn proposal_hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.header.encode(&mut buf);
        encode_signed_tx_list(&self.transactions, &mut buf);
        encode_evidence_list(&self.evidence, &mut buf);
        hash256(&buf)
    }

    /// Full block identity including finalize-time participation metadata.
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.header.encode(&mut buf);
        encode_signed_tx_list(&self.transactions, &mut buf);
        encode_evidence_list(&self.evidence, &mut buf);
        self.commit_participants.encode(&mut buf);
        encode_vote_list(&self.commit_precommits, &mut buf);
        hash256(&buf)
    }
}

impl Encode for Block {
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        encode_signed_tx_list(&self.transactions, out);
        encode_evidence_list(&self.evidence, out);
        self.commit_participants.encode(out);
        encode_vote_list(&self.commit_precommits, out);
    }
}

fn encode_signed_tx_list(txs: &[SignedTransaction], out: &mut Vec<u8>) {
    (txs.len() as u32).encode(out);
    for tx in txs {
        tx.encode(out);
    }
}

fn encode_evidence_list(items: &[EquivocationEvidence], out: &mut Vec<u8>) {
    (items.len() as u32).encode(out);
    for item in items {
        item.encode(out);
    }
}

fn encode_vote_list(items: &[SignedVote], out: &mut Vec<u8>) {
    (items.len() as u32).encode(out);
    for item in items {
        item.encode(out);
    }
}

fn decode_vote_list(buf: &[u8]) -> Result<(Vec<SignedVote>, usize), CoreError> {
    let (len, mut off) = u32::decode(buf)?;
    let mut items = Vec::with_capacity(len as usize);
    for _ in 0..len {
        let (item, n) = SignedVote::decode(&buf[off..])?;
        off += n;
        items.push(item);
    }
    Ok((items, off))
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

fn decode_evidence_list(buf: &[u8]) -> Result<(Vec<EquivocationEvidence>, usize), CoreError> {
    let (len, mut off) = u32::decode(buf)?;
    let mut items = Vec::with_capacity(len as usize);
    for _ in 0..len {
        let (item, n) = EquivocationEvidence::decode(&buf[off..])?;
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
        let (evidence, n) = decode_evidence_list(&buf[off..])?;
        off += n;
        let (commit_participants, n) = u8::decode(&buf[off..])?;
        off += n;
        let (commit_precommits, n) = decode_vote_list(&buf[off..])?;
        off += n;
        Ok((
            Block {
                header,
                transactions,
                evidence,
                commit_participants,
                commit_precommits,
            },
            off,
        ))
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
            evidence: Vec::new(),
            commit_participants: 0,
            commit_precommits: Vec::new(),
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

    #[test]
    fn proposal_hash_ignores_commit_participants() {
        let mut block = GenesisConfig {
            chain_id: [1u8; 32],
            timestamp: 1,
        }
        .genesis_block();
        block.commit_participants = 0x01;
        let h0 = block.proposal_hash();
        block.commit_participants = 0x0E;
        assert_eq!(block.proposal_hash(), h0);
        assert_ne!(block.hash(), h0);
    }
}
