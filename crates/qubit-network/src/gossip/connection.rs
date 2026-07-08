//! Peer connection lifecycle: handshake establishment, framing I/O, the
//! per-connection reader thread, and the shared peer registry.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use qubit_core::validator_set::ValidatorSetKeys;

use crate::codec::{decode_frame, encode_frame};
use crate::identity::GossipIdentity;
use crate::session::{handshake_inbound, handshake_outbound, EncryptedSession};
use crate::transport::TransportError;
use crate::NetworkMessage;

use super::discovery::Discovery;

pub(crate) const GOSSIP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Guard against absurd/malicious length prefixes on inbound gossip frames.
const MAX_GOSSIP_FRAME_LEN: usize = 16 * 1024 * 1024;

pub(crate) struct PeerConnection {
    pub(crate) stream: TcpStream,
    pub(crate) session: Arc<Mutex<EncryptedSession>>,
}

impl PeerConnection {
    pub(crate) fn peer_validator_id(&self) -> Option<u8> {
        self.session.lock().ok().map(|s| s.peer_id)
    }
}

/// Register a connection, de-duplicating by peer validator id (one session per
/// peer) and enforcing the connection budget. This is the authoritative gate for
/// `max_connections`: it runs under the peers lock, so concurrent inbound and
/// outbound establishments cannot race past the cap.
pub(crate) fn push_peer(
    store: &Arc<Mutex<Vec<PeerConnection>>>,
    conn: PeerConnection,
    max_connections: usize,
) {
    let Some(peer_id) = conn.peer_validator_id() else {
        return;
    };
    if let Ok(mut peers) = store.lock() {
        if peers.iter().any(|p| p.peer_validator_id() == Some(peer_id)) {
            return;
        }
        if peers.len() >= max_connections {
            return;
        }
        peers.push(conn);
    }
}

pub(crate) fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        off += stream.read(&mut buf[off..])?;
    }
    Ok(())
}

pub(crate) fn read_wire_body(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    read_exact(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_GOSSIP_FRAME_LEN {
        return Err(TransportError::Decode("frame too large".into()));
    }
    let mut body = vec![0u8; len];
    read_exact(stream, &mut body)?;
    Ok(body)
}

pub(crate) fn decode_encrypted_body(
    session: &mut EncryptedSession,
    body: &[u8],
) -> Result<NetworkMessage, TransportError> {
    let plaintext = session.decrypt_payload(body)?;
    decode_frame(&plaintext)
        .map(|(m, _)| m)
        .map_err(|e| TransportError::Decode(format!("{e:?}")))
}

pub(crate) fn write_encrypted_frame(
    stream: &mut TcpStream,
    session: &mut EncryptedSession,
    msg: &NetworkMessage,
) -> io::Result<()> {
    let plain = encode_frame(msg);
    let wire = session.encrypt_frame(&plain);
    stream.write_all(&wire)?;
    stream.flush()
}

fn configure_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(GOSSIP_WRITE_TIMEOUT));
    Ok(())
}

pub(crate) fn establish_outbound(
    mut stream: TcpStream,
    identity: &GossipIdentity,
    peer_id: u8,
    validator_set: &ValidatorSetKeys,
) -> Result<PeerConnection, TransportError> {
    configure_stream(&stream)?;
    let session = handshake_outbound(&mut stream, identity, peer_id, validator_set)?;
    Ok(PeerConnection {
        stream,
        session: Arc::new(Mutex::new(session)),
    })
}

pub(crate) fn establish_inbound(
    mut stream: TcpStream,
    identity: &GossipIdentity,
    validator_set: &ValidatorSetKeys,
) -> Result<PeerConnection, TransportError> {
    configure_stream(&stream)?;
    let session = handshake_inbound(&mut stream, identity, validator_set)?;
    Ok(PeerConnection {
        stream,
        session: Arc::new(Mutex::new(session)),
    })
}

pub(crate) fn spawn_reader(
    discovery: Arc<Discovery>,
    mut stream: TcpStream,
    session: Arc<Mutex<EncryptedSession>>,
) {
    thread::spawn(move || loop {
        let body = match read_wire_body(&mut stream) {
            Ok(b) => b,
            Err(_) => break,
        };
        let result = match session.lock() {
            Ok(mut sess) => decode_encrypted_body(&mut sess, &body),
            Err(_) => break,
        };
        match result {
            Ok(msg) => {
                #[cfg(test)]
                eprintln!(
                    "gossip reader from peer {}: {}",
                    session.lock().ok().map(|s| s.peer_id).unwrap_or(255),
                    message_kind(&msg)
                );
                // Peer-exchange is handled inside the network layer; app-level
                // messages are forwarded to the node. Stop if the app is gone.
                if !discovery.route_inbound(msg) {
                    break;
                }
            }
            Err(_e) => {
                #[cfg(test)]
                eprintln!("gossip reader decrypt/decode failed: {_e:?}");
                break;
            }
        }
    });
}

#[cfg(test)]
fn message_kind(msg: &NetworkMessage) -> &'static str {
    match msg {
        NetworkMessage::Consensus(_) => "Consensus",
        NetworkMessage::Transaction(_) => "Transaction",
        NetworkMessage::Finalized(_) => "Finalized",
        NetworkMessage::Ping => "Ping",
        NetworkMessage::Pong => "Pong",
        NetworkMessage::PeerAnnounce(_) => "PeerAnnounce",
    }
}
