//! Typed RPC client calls plus peer relay/push helpers.
//!
//! These are the outward-facing helpers used by the wallet CLI, the node
//! runtime, and integration tests. They translate domain values to/from the
//! wire [`RpcRequest`]/response frames.

use qubit_core::registry::ValidatorKey;
use qubit_core::Amount;
use std::io::Write;
use std::net::SocketAddr;
use std::thread;

use qubit_consensus::message::ConsensusMessage;
use qubit_core::account::Address;
use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::transaction::SignedTransaction;
use qubit_core::CoreError;
use qubit_storage::{HistoryInfo, StateCopy, STATE_COPIES};

use crate::observe::NodeHealth;

use super::protocol::RpcRequest;
use super::wire::{decode_error, read_frame, rpc_call, tcp_connect};

pub fn rpc_get_account(rpc: SocketAddr, addr: Address) -> Result<(Amount, u64), String> {
    let mut stream = tcp_connect(rpc)?;
    let req = RpcRequest::GetAccount(addr);
    let mut payload = Vec::new();
    req.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write: {e}"))?;

    let resp_payload = read_frame(&mut stream).map_err(|e| format!("read: {e}"))?;
    match resp_payload.first() {
        Some(3) => {
            let (balance, off) =
                Amount::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let (nonce, _) =
                u64::decode(&resp_payload[1 + off..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok((balance, nonce))
        }
        Some(2) => Err(decode_error(&resp_payload)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_get_balance(rpc: SocketAddr, addr: Address) -> Result<Amount, String> {
    let mut stream = tcp_connect(rpc)?;
    let req = RpcRequest::GetBalance(addr);
    let mut payload = Vec::new();
    req.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write: {e}"))?;

    let resp_payload = read_frame(&mut stream).map_err(|e| format!("read: {e}"))?;
    match resp_payload.first() {
        Some(0) => {
            let (bal, _) =
                Amount::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(bal)
        }
        Some(2) => Err(decode_error(&resp_payload)),
        _ => Err("unexpected rpc response".into()),
    }
}

/// Push a signed proposal or vote to peer validators via PushConsensus.
pub fn relay_consensus_to_peers(peer_rpcs: &[SocketAddr], msg: &ConsensusMessage) {
    for peer in peer_rpcs {
        let msg = msg.clone();
        let peer = *peer;
        thread::spawn(move || {
            let _ = rpc_push_consensus(peer, &msg);
        });
    }
}

fn rpc_push_consensus(rpc: SocketAddr, msg: &ConsensusMessage) -> Result<(), String> {
    let mut stream = tcp_connect(rpc)?;
    let req = RpcRequest::PushConsensus(msg.clone());
    let mut payload = Vec::new();
    req.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write: {e}"))?;

    let resp_payload = read_frame(&mut stream).map_err(|e| format!("read: {e}"))?;
    match resp_payload.first() {
        Some(1) => Ok(()),
        Some(2) => Err(decode_error(&resp_payload)),
        _ => Err("unexpected rpc response".into()),
    }
}

/// Push a transaction to peer validators via PushTx (ingest only — no relay loop).
pub fn relay_tx_to_peers(peer_rpcs: &[SocketAddr], tx: &SignedTransaction) {
    for peer in peer_rpcs {
        let tx = tx.clone();
        let peer = *peer;
        thread::spawn(move || {
            let _ = rpc_push_tx(peer, &tx);
        });
    }
}

fn rpc_push_tx(rpc: SocketAddr, tx: &SignedTransaction) -> Result<(), String> {
    let mut stream = tcp_connect(rpc)?;
    let req = RpcRequest::PushTx(tx.clone());
    let mut payload = Vec::new();
    req.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write: {e}"))?;

    let resp_payload = read_frame(&mut stream).map_err(|e| format!("read: {e}"))?;
    match resp_payload.first() {
        Some(1) => Ok(()),
        Some(2) => Err(decode_error(&resp_payload)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_submit_tx(rpc: SocketAddr, tx: &SignedTransaction) -> Result<(), String> {
    let mut stream = tcp_connect(rpc)?;
    let req = RpcRequest::SubmitTx(tx.clone());
    let mut payload = Vec::new();
    req.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write: {e}"))?;

    let resp_payload = read_frame(&mut stream).map_err(|e| format!("read: {e}"))?;
    match resp_payload.first() {
        Some(1) => Ok(()),
        Some(2) => Err(decode_error(&resp_payload)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_get_status(rpc: SocketAddr) -> Result<(u64, [u8; 32]), String> {
    let resp = rpc_call(rpc, &RpcRequest::GetStatus)?;
    match resp.first() {
        Some(4) => {
            let (height, off) = u64::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let (state_root, _) =
                <[u8; 32]>::decode(&resp[1 + off..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok((height, state_root))
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_get_validator_bond(rpc: SocketAddr, id: u8) -> Result<(Amount, bool), String> {
    let resp = rpc_call(rpc, &RpcRequest::GetValidatorBond(id))?;
    match resp.first() {
        Some(8) => {
            let (bonded, off) = Amount::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let (active, _) = u8::decode(&resp[1 + off..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok((bonded, active != 0))
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_get_block(rpc: SocketAddr, height: u64) -> Result<Option<Block>, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetBlock(height))?;
    match resp.first() {
        Some(5) => {
            let (block, _) = Block::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(Some(block))
        }
        Some(6) => Ok(None),
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

/// Fetch up to `count` contiguous finalized blocks starting at `start`.
///
/// The server caps the batch and returns only the contiguous prefix it holds,
/// so the result may be shorter than `count` (including empty). The caller
/// verifies each block independently before applying it.
pub fn rpc_get_block_range(rpc: SocketAddr, start: u64, count: u16) -> Result<Vec<Block>, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetBlockRange { start, count })?;
    match resp.first() {
        Some(10) => {
            let (len, mut off) = u32::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            off += 1; // account for tag byte
                      // The count is the peer's word. A peer may send fewer blocks than
                      // asked for but never more, and the reservation follows what was
                      // asked, not what is claimed, so a lie cannot ask for gigabytes.
            if len as usize > count as usize {
                return Err(format!("peer sent {len} blocks, asked for {count}"));
            }
            let mut blocks = Vec::with_capacity(len as usize);
            for _ in 0..len {
                let (block, n) =
                    Block::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
                off += n;
                blocks.push(block);
            }
            Ok(blocks)
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

/// How far back a peer's blocks go and which state copies it offers.
pub fn rpc_get_history(rpc: SocketAddr) -> Result<HistoryInfo, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetHistory)?;
    match resp.first() {
        Some(14) => decode_history(&resp[1..]).map_err(|e| format!("decode: {e:?}")),
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

fn decode_history(buf: &[u8]) -> Result<HistoryInfo, CoreError> {
    let (oldest_block, mut off) = u64::decode(buf)?;
    let (count, n) = u32::decode(&buf[off..])?;
    off += n;
    // Nodes keep a fixed small number, so more than that is not one of ours.
    if u64::from(count) > STATE_COPIES {
        return Err(CoreError::InvalidEncoding);
    }
    let mut states = Vec::new();
    for _ in 0..count {
        let (height, n) = u64::decode(&buf[off..])?;
        off += n;
        let (block_hash, n) = <[u8; 32]>::decode(&buf[off..])?;
        off += n;
        let (pieces, n) = u32::decode(&buf[off..])?;
        off += n;
        states.push(StateCopy {
            height,
            block_hash,
            pieces,
        });
    }
    Ok(HistoryInfo {
        oldest_block,
        states,
    })
}

pub(crate) fn rpc_get_state_piece(
    rpc: SocketAddr,
    height: u64,
    piece: u32,
) -> Result<Vec<u8>, String> {
    let mut resp = rpc_call(rpc, &RpcRequest::GetStatePiece { height, piece })?;
    match resp.first() {
        Some(15) => Ok(resp.split_off(1)),
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusDebugView {
    pub live_height: u64,
    pub round: u32,
    pub step: u8,
    pub mempool_len: u32,
    pub finalized_height: u64,
    pub has_proposal: bool,
    pub proposal_txs: u32,
    pub prevote_count: u32,
    pub precommit_count: u32,
    pub block_prevotes: u32,
    pub nil_prevotes: u32,
    pub block_precommits: u32,
    pub nil_precommits: u32,
    pub absent_count: u16,
    pub active_count: u16,
    pub min_active_floor: u16,
    pub halted_insufficient_validators: bool,
    pub quorum: u16,
    pub expected_proposer: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaltStatusView {
    pub halted_insufficient_validators: bool,
    pub active_count: u16,
    pub min_active_floor: u16,
}

pub fn rpc_get_consensus_debug(rpc: SocketAddr) -> Result<ConsensusDebugView, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetConsensusDebug)?;
    match resp.first() {
        Some(7) => {
            let mut off = 1;
            let (live_height, n) =
                u64::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (round, n) = u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (step, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (mempool_len, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (finalized_height, n) =
                u64::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (has_proposal, n) =
                u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (proposal_txs, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (prevote_count, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (precommit_count, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (block_prevotes, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (nil_prevotes, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (block_precommits, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (nil_precommits, n) =
                u32::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (absent_count, n) =
                u16::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (active_count, n) =
                u16::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (min_active_floor, n) =
                u16::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (halted_insufficient_validators, n) =
                u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (quorum, n) = u16::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (expected_proposer, _) =
                u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(ConsensusDebugView {
                live_height,
                round,
                step,
                mempool_len,
                finalized_height,
                has_proposal: has_proposal != 0,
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
                halted_insufficient_validators: halted_insufficient_validators != 0,
                quorum,
                expected_proposer,
            })
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_get_halt_status(rpc: SocketAddr) -> Result<HaltStatusView, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetHaltStatus)?;
    match resp.first() {
        Some(9) => {
            let (halted, off) = u8::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let (active_count, off2) =
                u16::decode(&resp[1 + off..]).map_err(|e| format!("decode: {e:?}"))?;
            let (min_active_floor, _) =
                u16::decode(&resp[1 + off + off2..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(HaltStatusView {
                halted_insufficient_validators: halted != 0,
                active_count,
                min_active_floor,
            })
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

/// Fetch the aggregate always-on health snapshot from a node's RPC.
pub fn rpc_get_node_health(rpc: SocketAddr) -> Result<NodeHealth, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetNodeHealth)?;
    match resp.first() {
        Some(11) => {
            let (health, _) =
                NodeHealth::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(health)
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn max_peer_finalized_height(peer_rpcs: &[SocketAddr]) -> u64 {
    peer_rpcs
        .iter()
        .filter_map(|p| rpc_get_status(*p).ok().map(|(h, _)| h))
        .max()
        .unwrap_or(0)
}

/// What a wallet needs to sign for a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainInfo {
    pub chain_id: [u8; 32],
    /// Version the next block must carry. Staking transactions need 2.
    pub protocol_version: u32,
    pub min_bond: Amount,
    /// What each transaction burns in the next block. A wallet sets its fee
    /// cap from this.
    pub base_fee: Amount,
}

/// One validator key as the staking registry sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeInfo {
    pub bonded: Amount,
    pub unbonding: Amount,
    pub status: StakeStatus,
    pub jailed_until: u64,
    pub banned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakeStatus {
    Pending,
    Active,
    Jailed,
}

pub fn rpc_get_chain_info(rpc: SocketAddr) -> Result<ChainInfo, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetChainInfo)?;
    match resp.first() {
        Some(12) => {
            let (chain_id, a) =
                <[u8; 32]>::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let (protocol_version, b) =
                u32::decode(&resp[1 + a..]).map_err(|e| format!("decode: {e:?}"))?;
            let (min_bond, c) =
                Amount::decode(&resp[1 + a + b..]).map_err(|e| format!("decode: {e:?}"))?;
            let (base_fee, _) =
                Amount::decode(&resp[1 + a + b + c..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(ChainInfo {
                chain_id,
                protocol_version,
                min_bond,
                base_fee,
            })
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

/// The registry entry for `key`, or `None` if it has never bonded.
pub fn rpc_get_stake(rpc: SocketAddr, key: ValidatorKey) -> Result<Option<StakeInfo>, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetStake(key))?;
    match resp.first() {
        Some(13) => {
            let mut off = 1;
            let (found, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (bonded, n) = Amount::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (unbonding, n) =
                Amount::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (status, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (jailed_until, n) =
                u64::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (banned, _) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            if found == 0 {
                return Ok(None);
            }
            let status = match status {
                0 => StakeStatus::Pending,
                1 => StakeStatus::Active,
                2 => StakeStatus::Jailed,
                _ => return Err("unknown validator status".into()),
            };
            Ok(Some(StakeInfo {
                bonded,
                unbonding,
                status,
                jailed_until,
                banned: banned != 0,
            }))
        }
        Some(2) => Err(decode_error(&resp)),
        _ => Err("unexpected rpc response".into()),
    }
}

#[cfg(test)]
mod hostile_peer_tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    /// A fake peer: accepts one connection, reads the request, then runs `act`
    /// on the stream. Returns the address to call.
    fn peer(act: impl FnOnce(std::net::TcpStream) + Send + 'static) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut len = [0u8; 4];
                let _ = stream.read_exact(&mut len);
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                let _ = stream.read_exact(&mut body);
                act(stream);
            }
        });
        addr
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn a_batch_claiming_billions_of_blocks_is_refused_without_allocating() {
        let mut payload = vec![10u8];
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        let addr = peer(move |mut s| {
            let _ = s.write_all(&frame(&payload));
        });
        let err = rpc_get_block_range(addr, 1, 64).unwrap_err();
        assert!(err.contains("asked for 64"), "{err}");
    }

    #[test]
    fn a_batch_larger_than_asked_for_is_refused() {
        let mut payload = vec![10u8];
        payload.extend_from_slice(&65u32.to_le_bytes());
        let addr = peer(move |mut s| {
            let _ = s.write_all(&frame(&payload));
        });
        assert!(rpc_get_block_range(addr, 1, 64).is_err());
    }

    #[test]
    fn a_peer_that_never_answers_cannot_hold_the_caller() {
        let addr = peer(|stream| {
            // Keep the connection open and say nothing.
            thread::sleep(Duration::from_secs(5));
            drop(stream);
        });
        let started = Instant::now();
        assert!(rpc_get_block_range(addr, 1, 64).is_err());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "waited {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn an_error_reply_with_a_false_length_comes_back_as_an_error() {
        let mut payload = vec![2u8];
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        let addr = peer(move |mut s| {
            let _ = s.write_all(&frame(&payload));
        });
        assert!(rpc_get_block_range(addr, 1, 64).is_err());
    }
}
