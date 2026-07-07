pub use crate::codec::{decode_frame, encode_frame};
pub use crate::gossip::GossipNode;
pub use crate::codec::NetworkMessage;

use std::io;
use std::net::SocketAddr;

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Decode(String),
}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        TransportError::Io(e)
    }
}

pub type PeerAddr = SocketAddr;
