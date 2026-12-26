//! TCP framing and low-level call helpers shared by the RPC server and client.
//!
//! Frame format: a 4-byte little-endian length prefix followed by an encoded
//! [`RpcRequest`] or [`RpcResponse`] payload.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use qubit_core::codec::{Decode, Encode};

use super::protocol::{RpcRequest, RpcResponse};

/// How long a running node waits for a peer to accept. Short, because the
/// wait holds up its other work and there are other peers to ask.
const NODE_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

/// How long a command a person typed waits. Long enough for the system to
/// resend a lost first packet, which it does after about one second and again
/// after three.
const COMMAND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

static IS_COMMAND: AtomicBool = AtomicBool::new(false);

/// Wait longer for connections from here on. For one-off commands, which have
/// one server to talk to and nothing else to hold up.
pub fn wait_as_a_command() {
    IS_COMMAND.store(true, Ordering::Relaxed);
}

fn connect_timeout() -> Duration {
    if IS_COMMAND.load(Ordering::Relaxed) {
        COMMAND_CONNECT_TIMEOUT
    } else {
        NODE_CONNECT_TIMEOUT
    }
}

/// Guard against absurd/malicious length prefixes on inbound frames.
const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// How long a reply may take once connected. Without it a peer that accepts
/// the connection and then says nothing would hold the caller forever, and the
/// caller is the thread that keeps this node syncing. Short under test so the
/// silent-peer test does not wait ten seconds.
#[cfg(not(test))]
const RPC_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const RPC_CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(500);

/// How long a peer whose connection attempt timed out is left alone. A port
/// that a firewall silently drops costs the full connect timeout on every try,
/// and the node tries every peer several times a tick. Left unchecked that
/// stretched each tick, and with it the block interval, to three times its
/// length on a network that only opened the gossip port.
const UNREACHABLE_BACKOFF: Duration = Duration::from_secs(20);

fn recently_unreachable() -> &'static Mutex<HashMap<SocketAddr, Instant>> {
    static TABLE: OnceLock<Mutex<HashMap<SocketAddr, Instant>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn in_backoff(addr: SocketAddr) -> bool {
    let mut table = recently_unreachable().lock().unwrap();
    match table.get(&addr) {
        Some(since) if since.elapsed() < UNREACHABLE_BACKOFF => true,
        Some(_) => {
            table.remove(&addr);
            false
        }
        None => false,
    }
}

pub(crate) fn tcp_connect(addr: SocketAddr) -> Result<TcpStream, String> {
    if in_backoff(addr) {
        return Err(format!(
            "connect {addr}: timed out a moment ago, not retrying yet"
        ));
    }
    let stream = TcpStream::connect_timeout(&addr, connect_timeout()).map_err(|e| {
        // Only a timeout means "dropped, will cost the same next time". A
        // refusal comes back at once, so there is nothing to save by waiting.
        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            recently_unreachable()
                .lock()
                .unwrap()
                .insert(addr, Instant::now());
        }
        format!("connect {addr}: {e}")
    })?;
    stream
        .set_read_timeout(Some(RPC_CLIENT_IO_TIMEOUT))
        .and_then(|_| stream.set_write_timeout(Some(RPC_CLIENT_IO_TIMEOUT)))
        .map_err(|e| format!("timeouts {addr}: {e}"))?;
    Ok(stream)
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
///
/// The length comes from the peer, so it is checked against what actually
/// arrived; a lie gets a generic message, not a panic.
pub(crate) fn decode_error(resp: &[u8]) -> String {
    let Some((len, off)) = resp.get(1..).and_then(|body| u32::decode(body).ok()) else {
        return "malformed error response".into();
    };
    let start = 1 + off;
    match start
        .checked_add(len as usize)
        .and_then(|end| resp.get(start..end))
    {
        Some(text) => String::from_utf8_lossy(text).into_owned(),
        None => "malformed error response".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_frame_that_lies_about_its_length_is_not_a_panic() {
        // Tag 2, then a length of four billion with no text behind it.
        let mut lying = vec![2u8];
        lying.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decode_error(&lying), "malformed error response");
        assert_eq!(decode_error(&[2u8]), "malformed error response");
        assert_eq!(decode_error(&[]), "malformed error response");

        let mut honest = vec![2u8];
        honest.extend_from_slice(&5u32.to_le_bytes());
        honest.extend_from_slice(b"nope!");
        assert_eq!(decode_error(&honest), "nope!");
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    #[test]
    fn a_peer_that_just_timed_out_is_skipped_without_waiting() {
        // Port 1 on a documentation-range address: nothing will answer, and the
        // table entry is what makes the second call instant.
        let addr: SocketAddr = "192.0.2.77:1".parse().unwrap();
        recently_unreachable()
            .lock()
            .unwrap()
            .insert(addr, Instant::now());
        let started = Instant::now();
        let err = tcp_connect(addr).unwrap_err();
        assert!(err.contains("not retrying yet"), "{err}");
        assert!(started.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn a_refused_connection_is_not_remembered() {
        // Nothing listens here, and a refusal comes back at once.
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let _ = tcp_connect(addr);
        assert!(!in_backoff(addr));
    }

    #[test]
    fn the_skip_ends() {
        let addr: SocketAddr = "192.0.2.78:1".parse().unwrap();
        recently_unreachable().lock().unwrap().insert(
            addr,
            Instant::now() - UNREACHABLE_BACKOFF - Duration::from_secs(1),
        );
        assert!(!in_backoff(addr));
    }
}
