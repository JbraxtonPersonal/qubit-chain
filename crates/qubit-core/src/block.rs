use qubit_crypto::hash256;

use crate::bitmap::ValidatorBitmap;
use crate::codec::{Decode, Encode};
use crate::consensus_vote::SignedVote;
use crate::evidence::EquivocationEvidence;
use crate::transaction::SignedTransaction;
use crate::CoreError;

/// Most transactions one block may carry. A signed transfer is about 5.3 KB, so
/// this keeps a block well inside the 16 MiB network frame limit.
pub const MAX_TRANSACTIONS_PER_BLOCK: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Rule set this block was built under; must match the schedule for `height`.
    pub protocol_version: u32,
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
        self.protocol_version.encode(out);
        self.height.encode(out);
        self.prev_hash.encode(out);
        self.state_root.encode(out);
        self.proposer.encode(out);
        self.timestamp.encode(out);
    }
}

impl Decode for BlockHeader {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (protocol_version, mut off) = u32::decode(buf)?;
        let (height, n) = u64::decode(&buf[off..])?;
        off += n;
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
                protocol_version,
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
    /// Signed precommits that finalized the PREVIOUS block, chosen by this
    /// block's proposer. Because it is part of the proposal, every node applies
    /// the same participation to downtime accounting, whichever valid quorum
    /// each of them happened to hold. Empty only at height 1 (parent is genesis).
    pub last_commit_precommits: Vec<SignedVote>,
    /// Bit `i` set when validator `i` precommitted for this block at finalize.
    /// Filled at finalize time; not part of the proposal vote hash. MUST be
    /// backed by `commit_precommits` — verified during block processing.
    pub commit_participants: ValidatorBitmap,
    /// Signed precommit certificate justifying `commit_participants`. Each vote
    /// is a Precommit for this block's `proposal_hash`. This makes participation
    /// independently verifiable by any node (including catch-up nodes) rather
    /// than a trusted claim from the proposer. Filled at finalize time.
    pub commit_precommits: Vec<SignedVote>,
}

impl Block {
    /// Block identity, and the hash that prevotes and precommits sign.
    ///
    /// Deliberately excludes this block's own finality certificate
    /// (`commit_participants`, `commit_precommits`): the precommits sign this
    /// hash, so including them would be circular, and two nodes that finalize the
    /// same block from different valid quorums must still agree on its identity.
    /// It includes `last_commit_precommits`, which the proposer chose and every
    /// voter saw.
    pub fn proposal_hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.header.encode(&mut buf);
        encode_signed_tx_list(&self.transactions, &mut buf);
        encode_evidence_list(&self.evidence, &mut buf);
        encode_vote_list(&self.last_commit_precommits, &mut buf);
        hash256(&buf)
    }

    /// Same as [`Block::proposal_hash`]: one identity, independent of which
    /// valid certificate a node holds for the block.
    pub fn hash(&self) -> [u8; 32] {
        self.proposal_hash()
    }
}

impl Encode for Block {
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        encode_signed_tx_list(&self.transactions, out);
        encode_evidence_list(&self.evidence, out);
        encode_vote_list(&self.last_commit_precommits, out);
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
    let (len, capacity) = crate::codec::checked_list_len(len, buf.len() - off)?;
    let mut items = Vec::with_capacity(capacity);
    for _ in 0..len {
        let (item, n) = SignedVote::decode(&buf[off..])?;
        off += n;
        items.push(item);
    }
    Ok((items, off))
}

fn decode_signed_tx_list(buf: &[u8]) -> Result<(Vec<SignedTransaction>, usize), CoreError> {
    let (len, mut off) = u32::decode(buf)?;
    let (len, capacity) = crate::codec::checked_list_len(len, buf.len() - off)?;
    let mut items = Vec::with_capacity(capacity);
    for _ in 0..len {
        let (item, n) = SignedTransaction::decode(&buf[off..])?;
        off += n;
        items.push(item);
    }
    Ok((items, off))
}

fn decode_evidence_list(buf: &[u8]) -> Result<(Vec<EquivocationEvidence>, usize), CoreError> {
    let (len, mut off) = u32::decode(buf)?;
    let (len, capacity) = crate::codec::checked_list_len(len, buf.len() - off)?;
    let mut items = Vec::with_capacity(capacity);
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
        let (last_commit_precommits, n) = decode_vote_list(&buf[off..])?;
        off += n;
        let (commit_participants, n) = ValidatorBitmap::decode(&buf[off..])?;
        off += n;
        let (commit_precommits, n) = decode_vote_list(&buf[off..])?;
        off += n;
        Ok((
            Block {
                header,
                transactions,
                evidence,
                last_commit_precommits,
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
                protocol_version: 1,
                height: 0,
                prev_hash: [0u8; 32],
                state_root: [0u8; 32],
                proposer: 0,
                timestamp: self.timestamp,
            },
            transactions: Vec::new(),
            evidence: Vec::new(),
            last_commit_precommits: Vec::new(),
            commit_participants: ValidatorBitmap::default(),
            commit_precommits: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_huge_declared_list_length_is_refused_without_allocating() {
        // Claims four billion transactions in a 4-byte buffer.
        let bytes = u32::MAX.to_le_bytes();
        assert!(decode_signed_tx_list(&bytes).is_err());
        assert!(decode_vote_list(&bytes).is_err());
        assert!(decode_evidence_list(&bytes).is_err());
    }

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
    fn identity_ignores_the_blocks_own_certificate() {
        let mut block = GenesisConfig {
            chain_id: [1u8; 32],
            timestamp: 1,
        }
        .genesis_block();
        block.commit_participants = 0x01.into();
        let h0 = block.hash();
        block.commit_participants = 0x0E.into();
        // Two nodes that finalize the same block from different valid quorums
        // must still agree on which block it is.
        assert_eq!(block.hash(), h0);
        assert_eq!(block.proposal_hash(), h0);
    }

    #[test]
    fn identity_covers_the_previous_commit_the_proposer_chose() {
        let mut block = GenesisConfig {
            chain_id: [1u8; 32],
            timestamp: 1,
        }
        .genesis_block();
        let before = block.hash();
        block.last_commit_precommits.push(SignedVote {
            vote: crate::consensus_vote::Vote {
                vote_type: crate::consensus_vote::VoteType::Precommit,
                height: 0,
                round: 0,
                block_hash: [7u8; 32],
                validator: 0,
            },
            signature: vec![0u8; 3309]
                .try_into()
                .unwrap_or_else(|_| unreachable!()),
        });
        assert_ne!(block.hash(), before);
    }
}
