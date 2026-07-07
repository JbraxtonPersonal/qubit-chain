//! Simple TCP gossip network layer.

pub mod codec;
pub mod gossip;
pub mod transport;

pub use codec::NetworkMessage;
pub use gossip::GossipNode;
pub use transport::{PeerAddr, TransportError};
