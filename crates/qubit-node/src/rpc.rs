//! Simple TCP RPC for balance queries and transaction submission.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const RPC_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

fn tcp_connect(addr: SocketAddr) -> Result<TcpStream, String> {
    TcpStream::connect_timeout(&addr, RPC_CONNECT_TIMEOUT)
        .map_err(|e| format!("connect {addr}: {e}"))
}

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent, ConsensusStep};
use qubit_consensus::message::ConsensusMessage;
use qubit_core::account::Address;
use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::transaction::SignedTransaction;
use qubit_core::CoreError;

#[derive(Clone, Debug)]
enum RpcRequest {
    GetBalance(Address),
    GetAccount(Address),
    SubmitTx(SignedTransaction),
    GetStatus,
    GetBlock(u64),
    GetValidatorBond(u8),
    GetHaltStatus,
    /// Ingest a transaction from a peer validator (no re-relay).
    PushTx(SignedTransaction),
    /// Live consensus view (integration diagnostics).
    GetConsensusDebug,
    /// Ingest a signed proposal or vote from a peer validator (no re-relay).
    PushConsensus(ConsensusMessage),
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
            RpcRequest::GetValidatorBond(id) => {
                out.push(8);
                id.encode(out);
            }
            RpcRequest::GetHaltStatus => out.push(9),
            RpcRequest::PushTx(tx) => {
                out.push(5);
                tx.encode(out);
            }
            RpcRequest::GetConsensusDebug => out.push(6),
            RpcRequest::PushConsensus(msg) => {
                out.push(7);
                msg.encode(out);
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
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RpcResponse {
    Balance(u64),
    SubmitOk,
    Account { balance: u64, nonce: u64 },
    Status { finalized_height: u64, state_root: [u8; 32] },
    Block(Block),
    BlockNotFound,
    ValidatorBond { bonded: u64, active: bool },
    HaltStatus {
        halted_insufficient_validators: bool,
        active_count: u8,
        min_active_floor: u8,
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
        absent_count: u8,
        active_count: u8,
        min_active_floor: u8,
        halted_insufficient_validators: bool,
        quorum: u8,
        expected_proposer: u8,
    },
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
            RpcResponse::ValidatorBond { bonded, active } => {
                out.push(8);
                bonded.encode(out);
                (*active as u8).encode(out);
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

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 4 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn write_response(stream: &mut TcpStream, resp: &RpcResponse) -> std::io::Result<()> {
    let mut payload = Vec::new();
    resp.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream.write_all(&len)?;
    stream.write_all(&payload)?;
    stream.flush()
}

pub type TxBroadcast = (SignedTransaction, Vec<ConsensusEvent>);

pub enum OutboundMsg {
    /// Wallet / local RPC submit — gossip + relay to peers.
    LocalSubmit(TxBroadcast),
    /// Peer PushTx ingest — dispatch consensus follow-up only.
    IngestEvents(Vec<ConsensusEvent>),
}

pub fn spawn_rpc_server(
    addr: SocketAddr,
    consensus: Arc<Mutex<ConsensusEngine>>,
    peer_rpcs: Vec<SocketAddr>,
    outbound: Sender<OutboundMsg>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let listener = match TcpListener::bind(addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("rpc bind failed on {addr}: {e}");
                return;
            }
        };
        eprintln!("rpc listening on {addr}");

        for stream in listener.incoming().flatten() {
            let consensus = Arc::clone(&consensus);
            let peer_rpcs = peer_rpcs.clone();
            let outbound = outbound.clone();
            thread::spawn(move || {
                if let Err(e) = handle_client(stream, consensus, peer_rpcs, outbound) {
                    eprintln!("rpc client error: {e}");
                }
            });
        }
    })
}

fn handle_client(
    mut stream: TcpStream,
    consensus: Arc<Mutex<ConsensusEngine>>,
    peer_rpcs: Vec<SocketAddr>,
    outbound: Sender<OutboundMsg>,
) -> std::io::Result<()> {
    let payload = read_frame(&mut stream)?;
    let (req, _) = RpcRequest::decode(&payload).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e:?}"))
    })?;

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
            let mut engine = consensus.lock().unwrap();
            if engine.has_tx(&tx.hash()) {
                RpcResponse::SubmitOk
            } else {
                match engine.ingest_transaction(tx.clone()) {
                    Ok(events) => {
                        drop(engine);
                        let _ = outbound.send(OutboundMsg::LocalSubmit((tx.clone(), events)));
                        let peers = peer_rpcs.clone();
                        std::thread::spawn(move || relay_tx_to_peers(&peers, &tx));
                        RpcResponse::SubmitOk
                    }
                    Err(e) => RpcResponse::Error(format!("{e:?}")),
                }
            }
        }
        RpcRequest::PushTx(tx) => {
            let mut engine = consensus.lock().unwrap();
            if engine.has_tx(&tx.hash()) {
                RpcResponse::SubmitOk
            } else {
                match engine.ingest_transaction(tx) {
                    Ok(events) => {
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
            let engine = consensus.lock().unwrap();
            let (finalized_height, state_root) = engine.status();
            RpcResponse::Status {
                finalized_height,
                state_root,
            }
        }
        RpcRequest::GetBlock(height) => {
            let engine = consensus.lock().unwrap();
            match engine.finalized_block(height) {
                Some(block) => RpcResponse::Block(block.clone()),
                None => RpcResponse::BlockNotFound,
            }
        }
        RpcRequest::GetValidatorBond(id) => {
            let engine = consensus.lock().unwrap();
            let bonded = engine
                .state()
                .validator_bonded_stake(id)
                .unwrap_or(0);
            let active = engine.state().validator_active(id).unwrap_or(false);
            RpcResponse::ValidatorBond { bonded, active }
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

pub fn rpc_get_account(rpc: SocketAddr, addr: Address) -> Result<(u64, u64), String> {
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
                u64::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let (nonce, _) =
                u64::decode(&resp_payload[1 + off..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok((balance, nonce))
        }
        Some(2) => {
            let (len, off) = u32::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let msg = String::from_utf8_lossy(&resp_payload[1 + off..1 + off + len as usize])
                .into_owned();
            Err(msg)
        }
        _ => Err("unexpected rpc response".into()),
    }
}

pub fn rpc_get_balance(rpc: SocketAddr, addr: Address) -> Result<u64, String> {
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
            let (bal, _) = u64::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            Ok(bal)
        }
        Some(2) => {
            let (len, off) = u32::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let msg = String::from_utf8_lossy(&resp_payload[1 + off..1 + off + len as usize])
                .into_owned();
            Err(msg)
        }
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
        Some(2) => {
            let (len, off) = u32::decode(&resp_payload[1..]).map_err(|e| format!("decode: {e:?}"))?;
            let msg = String::from_utf8_lossy(&resp_payload[1 + off..1 + off + len as usize])
                .into_owned();
            Err(msg)
        }
        _ => Err("unexpected rpc response".into()),
    }
}

fn rpc_call(rpc: SocketAddr, req: &RpcRequest) -> Result<Vec<u8>, String> {
    let mut stream = tcp_connect(rpc)?;
    let mut payload = Vec::new();
    req.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write: {e}"))?;
    read_frame(&mut stream).map_err(|e| format!("read: {e}"))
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

pub fn rpc_get_validator_bond(
    rpc: SocketAddr,
    id: u8,
) -> Result<(u64, bool), String> {
    let resp = rpc_call(rpc, &RpcRequest::GetValidatorBond(id))?;
    match resp.first() {
        Some(8) => {
            let (bonded, off) = u64::decode(&resp[1..]).map_err(|e| format!("decode: {e:?}"))?;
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
    pub absent_count: u8,
    pub active_count: u8,
    pub min_active_floor: u8,
    pub halted_insufficient_validators: bool,
    pub quorum: u8,
    pub expected_proposer: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaltStatusView {
    pub halted_insufficient_validators: bool,
    pub active_count: u8,
    pub min_active_floor: u8,
}

pub fn rpc_get_consensus_debug(rpc: SocketAddr) -> Result<ConsensusDebugView, String> {
    let resp = rpc_call(rpc, &RpcRequest::GetConsensusDebug)?;
    match resp.first() {
        Some(7) => {
            let mut off = 1;
            let (live_height, n) = u64::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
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
            let (has_proposal, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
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
            let (absent_count, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (active_count, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (min_active_floor, n) =
                u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (halted_insufficient_validators, n) =
                u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
            off += n;
            let (quorum, n) = u8::decode(&resp[off..]).map_err(|e| format!("decode: {e:?}"))?;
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
                u8::decode(&resp[1 + off..]).map_err(|e| format!("decode: {e:?}"))?;
            let (min_active_floor, _) = u8::decode(&resp[1 + off + off2..])
                .map_err(|e| format!("decode: {e:?}"))?;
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

pub fn max_peer_finalized_height(peer_rpcs: &[SocketAddr]) -> u64 {
    peer_rpcs
        .iter()
        .filter_map(|p| rpc_get_status(*p).ok().map(|(h, _)| h))
        .max()
        .unwrap_or(0)
}

pub fn sync_from_peer_rpcs(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    peer_rpcs: &[SocketAddr],
) -> Vec<ConsensusEvent> {
    let mut events = Vec::new();
    for peer in peer_rpcs {
        let Ok((peer_height, _)) = rpc_get_status(*peer) else {
            continue;
        };
        loop {
            let local_height = consensus.lock().unwrap().finalized_height();
            if local_height >= peer_height {
                break;
            }
            let next = local_height + 1;
            let Ok(Some(block)) = rpc_get_block(*peer, next) else {
                break;
            };
            let mut engine = consensus.lock().unwrap();
            let before = engine.finalized_height();
            let block_events = engine.catch_up_block(block);
            if engine.finalized_height() == before {
                let validator = engine.validator_id();
                let mempool = engine.pending_mempool_txs();
                // Preserve the durable store across the rebuild so persistence
                // does not silently stop after divergence recovery. Re-record
                // genesis so the store's snapshot matches the reset in-memory
                // state; subsequent catch-up blocks re-persist as they apply.
                let store = engine.take_store();
                drop(engine);
                let mut rebuilt = ConsensusEngine::rebuild_from_genesis(validator);
                if let Some(store) = store {
                    rebuilt.attach_store(store);
                    rebuilt.persist_head();
                }
                for tx in mempool {
                    let _ = rebuilt.ingest_transaction(tx);
                }
                *consensus.lock().unwrap() = rebuilt;
                events.clear();
                continue;
            }
            events.extend(block_events);
        }
    }
    let mut engine = consensus.lock().unwrap();
    if engine.height() <= engine.finalized_height() {
        let next = engine.finalized_height() + 1;
        events.extend(engine.start_height(next));
    }
    events
}

fn decode_error(resp: &[u8]) -> String {
    let (len, off) = u32::decode(&resp[1..]).unwrap_or((0, 0));
    String::from_utf8_lossy(&resp[1 + off..1 + off + len as usize]).into_owned()
}
