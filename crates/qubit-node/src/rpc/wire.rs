//! TCP framing and low-level call helpers shared by the RPC server and client.
//!
//! Frame format: a 4-byte little-endian length prefix followed by an encoded
//! [`RpcRequest`] or [`RpcResponse`] payload.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use qubit_core::codec::{Decode, Encode};

use super::protocol::{RpcRequest, RpcResponse};

const RPC_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

/// Guard against absurd/malicious length prefixes on inbound frames.
const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

pub(crate) fn tcp_connect(addr: SocketAddr) -> Result<TcpStream, String> {
    TcpStream::connect_timeout(&addr, RPC_CONNECT_TIMEOUT)
        .map_err(|e| format!("connect {addr}: {e}"))
}

pub(crate) fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

pub(crate) fn write_response(stream: &mut TcpStream, resp: &RpcResponse) -> std::io::Result<()> {
    let mut payload = Vec::new();
    resp.encode(&mut payload);
    let len = (payload.len() as u32).to_le_bytes();
    stream.write_all(&len)?;
    stream.write_all(&payload)?;
    stream.flush()
}

/// Send a request and return the raw response frame. Used by the typed client
/// helpers that then decode the response body.
pub(crate) fn rpc_call(rpc: SocketAddr, req: &RpcRequest) -> Result<Vec<u8>, String> {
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

/// Decode an [`RpcResponse::Error`] frame (tag byte 2) into its message string.
pub(crate) fn decode_error(resp: &[u8]) -> String {
    let (len, off) = u32::decode(&resp[1..]).unwrap_or((0, 0));
    String::from_utf8_lossy(&resp[1 + off..1 + off + len as usize]).into_owned()
}
