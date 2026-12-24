//! RPC wire protocol: request/response message types and their codec.
//!
//! These are crate-internal wire types; the public client API (see `client`)
//! exposes domain values, not these enums.

use qubit_consensus::message::ConsensusMessage;
use qubit_core::account::Address;
use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::registry::ValidatorKey;
use qubit_core::transaction::SignedTransaction;
use qubit_core::Amount;
use qubit_core::CoreError;
use qubit_storage::HistoryInfo;

use crate::observe::NodeHealth;

#[derive(Clone, Debug)]
pub(crate) enum RpcRequest {
    GetBalance(Address),
    GetAccount(Address),
    SubmitTx(SignedTransaction),
    GetStatus,
    GetBlock(u64),
    /// Batched catch-up: request finalized blocks `[start, start+count)`.
    GetBlockRange {
        start: u64,
        count: u16,
    },
    GetValidatorBond(u8),
    GetHaltStatus,
    /// Aggregate always-on health snapshot (observability).
    GetNodeHealth,
    /// Ingest a transaction from a peer validator (no re-relay).
    PushTx(SignedTransaction),
    /// Live consensus view (integration diagnostics).
    GetConsensusDebug,
    /// Ingest a signed proposal or vote from a peer validator (no re-relay).
    PushConsensus(ConsensusMessage),
    /// What a wallet needs to sign for this network: its id and rules now.
    GetChainInfo,
    /// What the staking registry holds for one validator key.
    GetStake(ValidatorKey),
    /// How far back this node's blocks go and which state copies it has.
    GetHistory,
    /// One piece of a state copy.
    GetStatePiece {
        height: u64,
        piece: u32,
    },
}

impl Encode for RpcRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            RpcRequest::GetBalance(addr) => {
                out.push(0);
                addr.0.encode(out);
            }
            RpcRequest::SubmitTx(tx) => {
                out.push(1);
                tx.encode(out);
            }
            RpcRequest::GetAccount(addr) => {
                out.push(2);
                addr.0.encode(out);
            }
            RpcRequest::GetStatus => out.push(3),
            RpcRequest::GetBlock(height) => {
                out.push(4);
                height.encode(out);
            }
            RpcRequest::GetBlockRange { start, count } => {
                out.push(10);
                start.encode(out);
                count.encode(out);
            }
            RpcRequest::GetValidatorBond(id) => {
                out.push(8);
                id.encode(out);
            }
            RpcRequest::GetHaltStatus => out.push(9),
            RpcRequest::GetNodeHealth => out.push(11),
            RpcRequest::PushTx(tx) => {
                out.push(5);
                tx.encode(out);
            }
            RpcRequest::GetConsensusDebug => out.push(6),
            RpcRequest::PushConsensus(msg) => {
                out.push(7);
                msg.encode(out);
            }
            RpcRequest::GetChainInfo => out.push(12),
            RpcRequest::GetStake(key) => {
                out.push(13);
                key.encode(out);
            }
            RpcRequest::GetHistory => out.push(14),
            RpcRequest::GetStatePiece { height, piece } => {
                out.push(15);
                height.encode(out);
                piece.encode(out);
            }
        }
    }
}

impl Decode for RpcRequest {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (tag, mut off) = u8::decode(buf)?;
        match tag {
            0 => {
                let (addr, n) = <[u8; 32]>::decode(&buf[off..])?;
                off += n;
                Ok((RpcRequest::GetBalance(Address(addr)), off))
            }
            1 => {
                let (tx, n) = SignedTransaction::decode(&buf[off..])?;
                off += n;
                Ok((RpcRequest::SubmitTx(tx), off))
            }
            2 => {
                let (addr, n) = <[u8; 32]>::decode(&buf[off..])?;
                off += n;
                Ok((RpcRequest::GetAccount(Address(addr)), off))
            }
            3 => Ok((RpcRequest::GetStatus, 1)),
            4 => {
                let (height, n) = u64::decode(&buf[off..])?;
                off += n;
                Ok((RpcRequest::GetBlock(height), off))
            }
            5 => {
                let (tx, n) = SignedTransaction::decode(&buf[off..])?;
                off += n;
                Ok((RpcRequest::PushTx(tx), off))
            }
            6 => Ok((RpcRequest::GetConsensusDebug, 1)),
            7 => {
                let (msg, n) = ConsensusMessage::decode(&buf[off..])?;
                Ok((RpcRequest::PushConsensus(msg), off + n))
            }
            8 => {
                let (id, n) = u8::decode(&buf[off..])?;
                Ok((RpcRequest::GetValidatorBond(id), off + n))
            }
            9 => Ok((RpcRequest::GetHaltStatus, 1)),
            10 => {
                let (start, n) = u64::decode(&buf[off..])?;
                off += n;
                let (count, n) = u16::decode(&buf[off..])?;
                off += n;
                Ok((RpcRequest::GetBlockRange { start, count }, off))
            }
            11 => Ok((RpcRequest::GetNodeHealth, 1)),
            12 => Ok((RpcRequest::GetChainInfo, 1)),
            13 => {
                let (key, n) = ValidatorKey::decode(&buf[off..])?;
                Ok((RpcRequest::GetStake(key), off + n))
            }
            14 => Ok((RpcRequest::GetHistory, 1)),
            15 => {
                let (height, n) = u64::decode(&buf[off..])?;
                off += n;
                let (piece, n) = u32::decode(&buf[off..])?;
                Ok((RpcRequest::GetStatePiece { height, piece }, off + n))
            }
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RpcResponse {
    Balance(Amount),
    SubmitOk,
    Account {
        balance: Amount,
        nonce: u64,
    },
    Status {
        finalized_height: u64,
        state_root: [u8; 32],
    },
    Block(Block),
    BlockNotFound,
    /// Contiguous finalized blocks for batched catch-up (may be shorter than
    /// requested if the server holds fewer, including empty).
    Blocks(Vec<Block>),
    ValidatorBond {
        bonded: Amount,
        active: bool,
    },
    /// Aggregate always-on health snapshot (observability).
    NodeHealthResp(NodeHealth),
    HaltStatus {
        halted_insufficient_validators: bool,
        active_count: u16,
        min_active_floor: u16,
    },
    ConsensusDebug {
        live_height: u64,
        round: u32,
        step: u8,
        mempool_len: u32,
        finalized_height: u64,
        has_proposal: bool,
        proposal_txs: u32,
        prevote_count: u32,
        precommit_count: u32,
        block_prevotes: u32,
        nil_prevotes: u32,
        block_precommits: u32,
        nil_precommits: u32,
        absent_count: u16,
        active_count: u16,
        min_active_floor: u16,
        halted_insufficient_validators: bool,
        quorum: u16,
        expected_proposer: u8,
    },
    ChainInfo {
        chain_id: [u8; 32],
        /// Version the next block must carry.
        protocol_version: u32,
        /// Smallest stake a new validator may register with right now.
        min_bond: Amount,
        /// What each transaction burns in the next block.
        base_fee: Amount,
    },
    /// The registry's view of one key; `found` is false for an unknown key.
    Stake {
        found: bool,
        bonded: Amount,
        /// Stake on its way back to the owner, still slashable.
        unbonding: Amount,
        /// 0 pending, 1 active, 2 jailed.
        status: u8,
        jailed_until: u64,
        banned: bool,
    },
    History(HistoryInfo),
    /// Raw bytes to the end of the frame.
    StatePiece(Vec<u8>),
    Error(String),
}

impl Encode for RpcResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            RpcResponse::Balance(v) => {
                out.push(0);
                v.encode(out);
            }
            RpcResponse::SubmitOk => out.push(1),
            RpcResponse::Error(msg) => {
                out.push(2);
                (msg.len() as u32).encode(out);
                out.extend_from_slice(msg.as_bytes());
            }
            RpcResponse::Account { balance, nonce } => {
                out.push(3);
                balance.encode(out);
                nonce.encode(out);
            }
            RpcResponse::Status {
                finalized_height,
                state_root,
            } => {
                out.push(4);
                finalized_height.encode(out);
                state_root.encode(out);
            }
            RpcResponse::Block(block) => {
                out.push(5);
                block.encode(out);
            }
            RpcResponse::BlockNotFound => out.push(6),
            RpcResponse::Blocks(blocks) => {
                out.push(10);
                (blocks.len() as u32).encode(out);
                for block in blocks {
                    block.encode(out);
                }
            }
            RpcResponse::ValidatorBond { bonded, active } => {
                out.push(8);
                bonded.encode(out);
                (*active as u8).encode(out);
            }
            RpcResponse::NodeHealthResp(health) => {
                out.push(11);
                health.encode(out);
            }
            RpcResponse::HaltStatus {
                halted_insufficient_validators,
                active_count,
                min_active_floor,
            } => {
                out.push(9);
                (*halted_insufficient_validators as u8).encode(out);
                active_count.encode(out);
                min_active_floor.encode(out);
            }
            RpcResponse::ChainInfo {
                chain_id,
                protocol_version,
                min_bond,
                base_fee,
            } => {
                out.push(12);
                chain_id.encode(out);
                protocol_version.encode(out);
                min_bond.encode(out);
                base_fee.encode(out);
            }
            RpcResponse::Stake {
                found,
                bonded,
                unbonding,
                status,
                jailed_until,
                banned,
            } => {
                out.push(13);
                (*found as u8).encode(out);
                bonded.encode(out);
                unbonding.encode(out);
                status.encode(out);
                jailed_until.encode(out);
                (*banned as u8).encode(out);
            }
            RpcResponse::History(info) => {
                out.push(14);
                info.oldest_block.encode(out);
                (info.states.len() as u32).encode(out);
                for copy in &info.states {
                    copy.height.encode(out);
                    copy.block_hash.encode(out);
                    copy.pieces.encode(out);
                }
            }
            RpcResponse::StatePiece(bytes) => {
                out.push(15);
                out.extend_from_slice(bytes);
            }
            RpcResponse::ConsensusDebug {
                live_height,
                round,
                step,
                mempool_len,
                finalized_height,
                has_proposal,
                proposal_txs,
                prevote_count,
                precommit_count,
                block_prevotes,
                nil_prevotes,
                block_precommits,
                nil_precommits,
                absent_count,
                active_count,
                min_active_floor,
                halted_insufficient_validators,
                quorum,
                expected_proposer,
            } => {
                out.push(7);
                live_height.encode(out);
                round.encode(out);
                step.encode(out);
                mempool_len.encode(out);
                finalized_height.encode(out);
                (*has_proposal as u8).encode(out);
                proposal_txs.encode(out);
                prevote_count.encode(out);
                precommit_count.encode(out);
                block_prevotes.encode(out);
                nil_prevotes.encode(out);
                block_precommits.encode(out);
                nil_precommits.encode(out);
                absent_count.encode(out);
                active_count.encode(out);
                min_active_floor.encode(out);
                (*halted_insufficient_validators as u8).encode(out);
                quorum.encode(out);
                expected_proposer.encode(out);
            }
        }
    }
}

#[cfg(test)]
mod amount_tests {
    use super::*;

    #[test]
    fn a_wide_balance_and_nonce_survive_the_account_response() {
        let balance: Amount = 7 * 10u128.pow(30);
        let mut buf = Vec::new();
        RpcResponse::Account { balance, nonce: 9 }.encode(&mut buf);
        assert_eq!(buf[0], 3);
        let (b, n) = Amount::decode(&buf[1..]).unwrap();
        let (nonce, _) = u64::decode(&buf[1 + n..]).unwrap();
        assert_eq!((b, nonce), (balance, 9));
    }
}

#[cfg(test)]
mod staking_rpc_tests {
    use super::*;

    #[test]
    fn the_new_requests_round_trip() {
        for req in [
            RpcRequest::GetChainInfo,
            RpcRequest::GetStake([7u8; qubit_crypto::DSA_PUBKEY_LEN]),
            RpcRequest::GetHistory,
            RpcRequest::GetStatePiece {
                height: 25_000,
                piece: 3,
            },
        ] {
            let mut buf = Vec::new();
            req.encode(&mut buf);
            let (back, read) = RpcRequest::decode(&buf).unwrap();
            assert_eq!(read, buf.len());
            let mut again = Vec::new();
            back.encode(&mut again);
            assert_eq!(buf, again);
        }
    }

    #[test]
    fn a_truncated_stake_request_is_refused() {
        let mut buf = Vec::new();
        RpcRequest::GetStake([1u8; qubit_crypto::DSA_PUBKEY_LEN]).encode(&mut buf);
        buf.truncate(buf.len() - 1);
        assert!(RpcRequest::decode(&buf).is_err());
    }
}
