//! Peer connection lifecycle: handshake establishment, framing I/O, the
//! per-connection reader thread, and the shared peer registry.

use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::codec::{decode_frame, encode_frame};
use crate::identity::GossipIdentity;
use crate::node_handshake::{self, NodeSession};
use crate::node_identity::NodeId;
use crate::session::read_exact;
use crate::transport::TransportError;
use crate::NetworkMessage;

use super::discovery::Discovery;

pub(crate) const GOSSIP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Guard against absurd/malicious length prefixes on inbound gossip frames.
const MAX_GOSSIP_FRAME_LEN: usize = 16 * 1024 * 1024;

pub(crate) struct PeerConnection {
    pub(crate) stream: TcpStream,
    pub(crate) session: Arc<Mutex<NodeSession>>,
    /// True when this node opened the connection. Used to pick a survivor when
    /// both sides dial each other at once (see [`push_peer`]).
    pub(crate) dialed_by_us: bool,
}

impl PeerConnection {
    pub(crate) fn peer_node_id(&self) -> Option<NodeId> {
        self.session.lock().ok().map(|s| s.peer())
    }
}

/// Register a connection, de-duplicating by peer node id (one session per
/// peer) and enforcing the connection budget. This is the authoritative gate for
/// `max_connections`: it runs under the peers lock, so concurrent inbound and
/// outbound establishments cannot race past the cap.
///
/// Two nodes can dial each other at the same moment, leaving two sessions to the
/// same peer. Both ends apply the same rule, so they keep the same one: the
/// session opened by the node with the lower id. Without a shared rule each side
/// could keep a different session and close the other's.
pub(crate) fn push_peer(
    store: &Arc<Mutex<Vec<PeerConnection>>>,
    conn: PeerConnection,
    max_connections: usize,
    local: NodeId,
) {
    let Some(peer_id) = conn.peer_node_id() else {
        return;
    };
    if let Ok(mut peers) = store.lock() {
        if let Some(pos) = peers.iter().position(|p| p.peer_node_id() == Some(peer_id)) {
            let dialer_of = |c: &PeerConnection| if c.dialed_by_us { local } else { peer_id };
            if dialer_of(&conn) < dialer_of(&peers[pos]) {
                let loser = peers.swap_remove(pos);
                let _ = loser.stream.shutdown(Shutdown::Both);
                peers.push(conn);
            } else {
                let _ = conn.stream.shutdown(Shutdown::Both);
            }
            return;
        }
        if peers.len() >= max_connections {
            let _ = conn.stream.shutdown(Shutdown::Both);
            return;
        }
        peers.push(conn);
    }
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
    session: &mut NodeSession,
    body: &[u8],
) -> Result<NetworkMessage, TransportError> {
    let plaintext = session.decrypt_payload(body)?;
    decode_frame(&plaintext)
        .map(|(m, _)| m)
        .map_err(|e| TransportError::Decode(format!("{e:?}")))
}

pub(crate) fn write_encrypted_frame(
    stream: &mut TcpStream,
    session: &mut NodeSession,
    msg: &NetworkMessage,
) -> io::Result<()> {
    let plain = encode_frame(msg);
    let wire = session
        .encrypt_frame(&plain)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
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
    expected: &NodeId,
) -> Result<PeerConnection, TransportError> {
    configure_stream(&stream)?;
    let session = node_handshake::dial(&mut stream, identity.node(), expected)?;
    Ok(PeerConnection {
        stream,
        session: Arc::new(Mutex::new(session)),
        dialed_by_us: true,
    })
}

pub(crate) fn establish_inbound(
    mut stream: TcpStream,
    identity: &GossipIdentity,
) -> Result<PeerConnection, TransportError> {
    configure_stream(&stream)?;
    let session = node_handshake::accept(&mut stream, identity.node())?;
    Ok(PeerConnection {
        stream,
        session: Arc::new(Mutex::new(session)),
        dialed_by_us: false,
    })
}

pub(crate) fn spawn_reader(
    discovery: Arc<Discovery>,
    mut stream: TcpStream,
    session: Arc<Mutex<NodeSession>>,
) {
    let Some(peer) = session.lock().ok().map(|s| s.peer()) else {
        return;
    };
    let Ok(remote) = stream.peer_addr() else {
        return;
    };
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
                    session
                        .lock()
                        .ok()
                        .map(|s| s.peer().to_string())
                        .unwrap_or_default(),
                    message_kind(&msg)
                );
                // Peer-exchange is handled inside the network layer; app-level
                // messages are forwarded to the node. Stop if the app is gone.
                if !discovery.route_inbound(msg, peer, remote.ip()) {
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
