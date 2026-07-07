//! Simple TCP RPC for balance queries and transaction submission.



use std::io::{Read, Write};

use std::net::{SocketAddr, TcpListener, TcpStream};

use std::sync::mpsc::Sender;

use std::sync::{Arc, Mutex};

use std::thread;



use qubit_consensus::engine::ConsensusEngine;

use qubit_core::account::Address;

use qubit_core::codec::{Decode, Encode};

use qubit_core::transaction::SignedTransaction;

use qubit_core::CoreError;



#[derive(Clone, Debug)]

enum RpcRequest {

    GetBalance(Address),

    GetAccount(Address),

    SubmitTx(SignedTransaction),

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

            _ => Err(CoreError::InvalidEncoding),

        }

    }

}



#[derive(Clone, Debug, PartialEq, Eq)]

enum RpcResponse {

    Balance(u64),

    SubmitOk,

    Account { balance: u64, nonce: u64 },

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



pub fn spawn_rpc_server(

    addr: SocketAddr,

    consensus: Arc<Mutex<ConsensusEngine>>,

    tx_outbound: Sender<SignedTransaction>,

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

            let tx_outbound = tx_outbound.clone();

            thread::spawn(move || {

                if let Err(e) = handle_client(stream, consensus, tx_outbound) {

                    eprintln!("rpc client error: {e}");

                }

            });

        }

    })

}



fn handle_client(

    mut stream: TcpStream,

    consensus: Arc<Mutex<ConsensusEngine>>,

    tx_outbound: Sender<SignedTransaction>,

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

                match engine.submit_transaction(tx.clone()) {

                    Ok(()) => {

                        drop(engine);

                        let _ = tx_outbound.send(tx);

                        RpcResponse::SubmitOk

                    }

                    Err(e) => RpcResponse::Error(format!("{e:?}")),

                }

            }

        }

    };



    write_response(&mut stream, &resp)

}



pub fn rpc_get_account(rpc: SocketAddr, addr: Address) -> Result<(u64, u64), String> {

    let mut stream = TcpStream::connect(rpc).map_err(|e| format!("connect: {e}"))?;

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

    let mut stream = TcpStream::connect(rpc).map_err(|e| format!("connect: {e}"))?;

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



pub fn rpc_submit_tx(rpc: SocketAddr, tx: &SignedTransaction) -> Result<(), String> {

    let mut stream = TcpStream::connect(rpc).map_err(|e| format!("connect: {e}"))?;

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

