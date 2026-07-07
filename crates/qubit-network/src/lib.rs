//! Simple TCP gossip network layer.

pub mod codec;
pub mod gossip;
pub mod identity;
pub mod session;
pub mod transport;

pub use codec::NetworkMessage;
pub use gossip::GossipNode;
pub use identity::{peers_for_testnet, GossipIdentity, PeerInfo};
pub use transport::{PeerAddr, TransportError};
