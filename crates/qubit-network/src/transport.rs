pub use crate::codec::NetworkMessage;
pub use crate::codec::{decode_frame, encode_frame};
pub use crate::gossip::GossipNode;

use std::io;
use std::net::SocketAddr;

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Decode(String),
    Handshake(String),
    Crypto(String),
}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        TransportError::Io(e)
    }
}

pub type PeerAddr = SocketAddr;
