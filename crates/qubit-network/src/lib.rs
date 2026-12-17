//! Simple TCP gossip network layer.

pub mod codec;
pub mod gossip;
pub mod identity;
pub mod node_handshake;
pub mod node_identity;
pub mod peerbook;
pub mod session;
pub mod transport;

pub use codec::NetworkMessage;
pub use gossip::GossipNode;
pub use identity::{peers_for_testnet, GossipIdentity, PeerId, PeerInfo};
pub use node_identity::{NodeAddr, NodeId, NodeIdentity};
pub use peerbook::{PeerBook, DEFAULT_MAX_CONNECTIONS};
pub use transport::{PeerAddr, TransportError};
