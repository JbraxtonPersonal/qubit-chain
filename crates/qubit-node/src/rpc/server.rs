//! The listening RPC server: accepts connections and handles each request
//! against the shared consensus engine.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use crate::limits::{ConcurrencyLimit, PerIpLimit};
use std::sync::{Arc, Mutex};
use std::thread;

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent, ConsensusStep};
use qubit_core::codec::Decode;
use qubit_core::transaction::SignedTransaction;
use qubit_core::{Amount, ValidatorStatus};
use qubit_storage::ChainStore;

use crate::observe::registry::HealthRegistry;
use crate::observe::{snapshot, NodeHealth};

use super::client::relay_tx_to_peers;
use super::protocol::{RpcRequest, RpcResponse};
use super::wire::{read_frame, write_response};

pub type TxBroadcast = (SignedTransaction, Vec<ConsensusEvent>);

/// Maximum finalized blocks returned per `GetBlockRange`. Sized so a batch stays
/// well under the 4 MiB RPC frame limit while amortizing round-trips over a long
/// catch-up; the client requests successive ranges until caught up.
const MAX_BLOCKS_PER_RANGE: usize = 64;

pub enum OutboundMsg {
    /// Wallet / local RPC submit — gossip + relay to peers.
    LocalSubmit(TxBroadcast),
    /// Peer PushTx ingest — dispatch consensus follow-up only.
    IngestEvents(Vec<ConsensusEvent>),
}

/// Requests served at once. Peers and wallets need a handful; this only has to
/// stop a flood from exhausting threads.
const MAX_CONCURRENT_RPC: usize = 128;
/// Requests one remote address may have in flight. Well under the total, so a
/// single machine cannot fill every slot and lock peers and wallets out.
const MAX_RPC_PER_IP: usize = 16;
/// Background relays of a submitted transaction at once; excess ones are
/// skipped because gossip carries the transaction anyway.
const MAX_CONCURRENT_RELAYS: usize = 16;
/// A client that stalls mid-request is dropped after this long.
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(15);

pub fn spawn_rpc_server(
    addr: SocketAddr,
    consensus: Arc<Mutex<ConsensusEngine>>,
    // Durable history for GetBlock / GetBlockRange (not held in the engine).
    store: Arc<ChainStore>,
    peer_rpcs: Vec<SocketAddr>,
    registry: Arc<HealthRegistry>,
    outbound: SyncSender<OutboundMsg>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let listener = match TcpListener::bind(addr) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(%addr, error = %e, "rpc bind failed");
                return;
            }
        };
        tracing::info!(%addr, "rpc listening");

        let limit = ConcurrencyLimit::new(MAX_CONCURRENT_RPC);
        let relays = ConcurrencyLimit::new(MAX_CONCURRENT_RELAYS);
        let per_ip = PerIpLimit::new(MAX_RPC_PER_IP);
        for stream in listener.incoming().flatten() {
            let Ok(remote) = stream.peer_addr() else {
                continue;
            };
            // Per-address first, so a refused flood never uses a shared slot.
            let Some(ip_permit) = per_ip.try_acquire(remote.ip()) else {
                tracing::debug!(%remote, "rpc: too many connections from this address");
                continue;
            };
            let Some(permit) = limit.try_acquire() else {
                tracing::warn!("rpc busy: connection refused");
                continue;
            };
            let relays = relays.clone();
            let consensus = Arc::clone(&consensus);
            let store = Arc::clone(&store);
            let peer_rpcs = peer_rpcs.clone();
            let registry = Arc::clone(&registry);
            let outbound = outbound.clone();
            thread::spawn(move || {
                let _permit = permit;
                let _ip_permit = ip_permit;
                if let Err(e) = handle_client(
                    stream, consensus, store, peer_rpcs, registry, outbound, relays,
                ) {
                    tracing::debug!(error = %e, "rpc client error");
                }
            });
        }
    })
}

/// Checks a transaction's signature before the engine lock is taken. Signature
/// checks are the costly part of admitting a transaction; done under the lock,
/// a stranger streaming forged ones would stall block production for everyone.
fn signature_checks_out(consensus: &Mutex<ConsensusEngine>, tx: &SignedTransaction) -> bool {
    // Hold the lock only long enough to copy the 32-byte chain id.
    let chain_id = *consensus.lock().unwrap().state().chain_id();
    tx.verify(&chain_id)
}

fn handle_client(
    mut stream: TcpStream,
    consensus: Arc<Mutex<ConsensusEngine>>,
    store: Arc<ChainStore>,
    peer_rpcs: Vec<SocketAddr>,
    registry: Arc<HealthRegistry>,
    outbound: SyncSender<OutboundMsg>,
    relays: ConcurrencyLimit,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(RPC_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(RPC_IO_TIMEOUT))?;
    let payload = read_frame(&mut stream)?;
    let (req, _) = RpcRequest::decode(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e:?}")))?;

    let resp = match req {
        RpcRequest::GetBalance(addr) => {
            let engine = consensus.lock().unwrap();
            let balance = engine
                .state()
                .account(&addr)
                .map(|a| a.balance)
                .unwrap_or(0);
            RpcResponse::Balance(balance)
        }
        RpcRequest::GetAccount(addr) => {
            let engine = consensus.lock().unwrap();
            let acct = engine.state().account(&addr);
            let (balance, nonce) = acct.map(|a| (a.balance, a.nonce)).unwrap_or((0, 0));
            RpcResponse::Account { balance, nonce }
        }
        RpcRequest::SubmitTx(tx) => {
            if !signature_checks_out(&consensus, &tx) {
                return write_response(&mut stream, &RpcResponse::Error("bad signature".into()));
            }
            let mut engine = consensus.lock().unwrap();
            if engine.has_tx(&tx.hash()) {
                RpcResponse::SubmitOk
            } else {
                match engine.ingest_transaction(tx.clone()) {
                    Ok(events) => {
                        drop(engine);
                        let _ = outbound.send(OutboundMsg::LocalSubmit((tx.clone(), events)));
                        let peers = peer_rpcs.clone();
                        if let Some(permit) = relays.try_acquire() {
                            std::thread::spawn(move || {
                                let _permit = permit;
                                relay_tx_to_peers(&peers, &tx)
                            });
                        }
                        RpcResponse::SubmitOk
                    }
                    Err(e) => RpcResponse::Error(format!("{e:?}")),
                }
            }
        }
        RpcRequest::PushTx(tx) => {
            if !signature_checks_out(&consensus, &tx) {
                return write_response(&mut stream, &RpcResponse::Error("bad signature".into()));
            }
            let mut engine = consensus.lock().unwrap();
            if engine.has_tx(&tx.hash()) {
                RpcResponse::SubmitOk
            } else {
                match engine.ingest_transaction(tx) {
                    Ok(events) => {
                        // Release the engine before the send: it can wait for
                        // room in the queue, and the runtime needs the engine
                        // to make that room.
                        drop(engine);
                        if !events.is_empty() {
                            let _ = outbound.send(OutboundMsg::IngestEvents(events));
                        }
                        RpcResponse::SubmitOk
                    }
                    Err(e) => RpcResponse::Error(format!("{e:?}")),
                }
            }
        }
        RpcRequest::GetStatus => {
            let (finalized_height, state_root) = consensus.lock().unwrap().status();
            // Report what is on disk, not what is only in memory: a peer that
            // trusts this height will ask for blocks up to it, and a crash
            // right now would roll this node back to what is stored.
            let (finalized_height, state_root) = match store.durable_height() {
                Ok(Some(durable)) if durable < finalized_height => {
                    match store.load_block(durable) {
                        Ok(Some(block)) => (durable, block.header.state_root),
                        _ => (finalized_height, state_root),
                    }
                }
                _ => (finalized_height, state_root),
            };
            RpcResponse::Status {
                finalized_height,
                state_root,
            }
        }
        RpcRequest::GetBlock(height) => match store.load_block(height) {
            Ok(Some(block)) => RpcResponse::Block(block),
            Ok(None) => RpcResponse::BlockNotFound,
            Err(e) => RpcResponse::Error(format!("store: {e}")),
        },
        RpcRequest::GetBlockRange { start, count } => {
            // Cap the batch so one request can't force an unbounded response or
            // exceed the 4 MiB frame limit; the client loops for more.
            let count = (count as usize).min(MAX_BLOCKS_PER_RANGE);
            let mut blocks = Vec::with_capacity(count);
            for height in start..start.saturating_add(count as u64) {
                match store.load_block(height) {
                    Ok(Some(block)) => blocks.push(block),
                    Ok(None) => break, // contiguous only; stop at first gap
                    Err(e) => {
                        return write_response(
                            &mut stream,
                            &RpcResponse::Error(format!("store: {e}")),
                        );
                    }
                }
            }
            RpcResponse::Blocks(blocks)
        }
        RpcRequest::GetHistory => match store.history_info() {
            Ok(info) => RpcResponse::History(info),
            Err(e) => RpcResponse::Error(format!("store: {e}")),
        },
        RpcRequest::GetStatePiece { height, piece } => match store.state_piece(height, piece) {
            Ok(Some(bytes)) => RpcResponse::StatePiece(bytes),
            Ok(None) => RpcResponse::Error("no such state copy".into()),
            Err(e) => RpcResponse::Error(format!("store: {e}")),
        },
        RpcRequest::GetValidatorBond(id) => {
            let engine = consensus.lock().unwrap();
            let state = engine.state();
            // A seat number means the seat in the set that is in force now.
            // Under staking that set and each member's stake live in the
            // registry; the fixed list only answers before staking begins.
            let seated = engine
                .consensus_participants()
                .get(id as usize)
                .and_then(|key| state.registry().get(key));
            let (bonded, active) = match seated {
                Some(entry) => (
                    entry.bonded,
                    entry.status == qubit_core::registry::ValidatorStatus::Active,
                ),
                None => (
                    state.validator_bonded_stake(id).unwrap_or(0),
                    state.validator_active(id).unwrap_or(false),
                ),
            };
            RpcResponse::ValidatorBond { bonded, active }
        }
        RpcRequest::GetChainInfo => {
            let engine = consensus.lock().unwrap();
            let state = engine.state();
            match state.min_bond() {
                Ok(min_bond) => RpcResponse::ChainInfo {
                    chain_id: *state.chain_id(),
                    protocol_version: state.protocol_version_at(engine.finalized_height() + 1),
                    min_bond,
                    base_fee: state.base_fee(),
                },
                Err(e) => RpcResponse::Error(format!("chain info: {e:?}")),
            }
        }
        RpcRequest::GetStake(key) => {
            let engine = consensus.lock().unwrap();
            match engine.state().registry().get(&key) {
                Some(entry) => RpcResponse::Stake {
                    found: true,
                    bonded: entry.bonded,
                    unbonding: entry
                        .unbonding
                        .iter()
                        .fold(0, |acc: Amount, u| acc.saturating_add(u.amount)),
                    status: match entry.status {
                        ValidatorStatus::Pending => 0,
                        ValidatorStatus::Active => 1,
                        ValidatorStatus::Jailed => 2,
                    },
                    jailed_until: entry.jailed_until,
                    banned: entry.banned,
                },
                None => RpcResponse::Stake {
                    found: false,
                    bonded: 0,
                    unbonding: 0,
                    status: 0,
                    jailed_until: 0,
                    banned: false,
                },
            }
        }
        RpcRequest::GetHaltStatus => {
            let engine = consensus.lock().unwrap();
            let d = engine.debug_view();
            RpcResponse::HaltStatus {
                halted_insufficient_validators: d.halted_insufficient_validators,
                active_count: d.active_count,
                min_active_floor: d.min_active_floor,
            }
        }
        RpcRequest::GetNodeHealth => {
            // Same snapshot builder the metrics endpoint and health log use.
            let health: NodeHealth = snapshot(&consensus, &registry);
            RpcResponse::NodeHealthResp(health)
        }
        RpcRequest::GetConsensusDebug => {
            let engine = consensus.lock().unwrap();
            let d = engine.debug_view();
            let step = match d.step {
                ConsensusStep::Propose => 0u8,
                ConsensusStep::Prevote => 1,
                ConsensusStep::Precommit => 2,
                ConsensusStep::Commit => 3,
            };
            RpcResponse::ConsensusDebug {
                live_height: d.live_height,
                round: d.round,
                step,
                mempool_len: d.mempool_len,
                finalized_height: d.finalized_height,
                has_proposal: d.has_proposal,
                proposal_txs: d.proposal_txs,
                prevote_count: d.prevote_count,
                precommit_count: d.precommit_count,
                block_prevotes: d.block_prevotes,
                nil_prevotes: d.nil_prevotes,
                block_precommits: d.block_precommits,
                nil_precommits: d.nil_precommits,
                absent_count: d.absent_count,
                active_count: d.active_count,
                min_active_floor: d.min_active_floor,
                halted_insufficient_validators: d.halted_insufficient_validators,
                quorum: d.quorum,
                expected_proposer: d.expected_proposer,
            }
        }
        RpcRequest::PushConsensus(msg) => {
            let mut engine = consensus.lock().unwrap();
            let events = engine.handle_message(msg);
            drop(engine);
            if !events.is_empty() {
                let _ = outbound.send(OutboundMsg::IngestEvents(events));
            }
            RpcResponse::SubmitOk
        }
    };

    write_response(&mut stream, &resp)
}
