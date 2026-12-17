//! Peer identity for gossip, built on the node-key identities in
//! [`crate::node_identity`].
//!
//! A peer is identified by the hash of its own signing key, not by a validator
//! index, so any node can join the network. Whether a given peer is a
//! *validator* is decided by the consensus layer (see `qubit-node`), not here.

use std::fmt;
use std::net::SocketAddr;

use qubit_core::validator_keys::dev_validator_keypair;

use crate::node_identity::{NodeAddr, NodeId, NodeIdentity};

/// Opaque network identity of a peer.
///
/// A thin wrapper over [`NodeId`] so the discovery and peer-book code keeps
/// moving one stable type around even if the id scheme changes again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(NodeId);

impl PeerId {
    pub fn from_node(id: NodeId) -> Self {
        PeerId(id)
    }

    pub fn node_id(&self) -> NodeId {
        self.0
    }

    /// Peer id of a validator running on the deterministic `--dev-keys`.
    ///
    /// DEV/TEST ONLY: dev keys are public, so anyone can compute this id and
    /// impersonate the peer. Production code derives ids from the real
    /// validator set instead.
    pub fn from_validator(id: u8) -> Self {
        PeerId(dev_node_identity(id).node_id())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Deterministic node identity for a dev validator (`--dev-keys`).
///
/// A validator's node key IS its validator signing key, so a validator's
/// network identity needs no separate key file.
fn dev_node_identity(validator_id: u8) -> NodeIdentity {
    NodeIdentity::from_seed(dev_validator_keypair(validator_id).seed())
}

/// Local node identity used to authenticate gossip connections.
#[derive(Clone)]
pub struct GossipIdentity {
    node: NodeIdentity,
}

impl GossipIdentity {
    pub fn new(node: NodeIdentity) -> Self {
        Self { node }
    }

    /// Dev/test identity with deterministic keys (`--dev-keys`).
    pub fn from_validator(validator_id: u8) -> Self {
        Self::new(dev_node_identity(validator_id))
    }

    pub fn node(&self) -> &NodeIdentity {
        &self.node
    }

    pub fn node_id(&self) -> NodeId {
        self.node.node_id()
    }

    pub fn peer_id(&self) -> PeerId {
        PeerId::from_node(self.node.node_id())
    }
}

/// A gossip peer: a network address plus the node id it must prove it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    pub id: PeerId,
}

impl PeerInfo {
    pub fn new(id: PeerId, addr: SocketAddr) -> Self {
        Self { addr, id }
    }

    /// Parse a peer in `nodeid@addr` form, where `nodeid` is the 64-character
    /// hex node id. The id is required because the dialer pins it: a peer that
    /// cannot prove it holds that key is refused.
    pub fn parse(s: &str) -> Result<Self, String> {
        let NodeAddr { id, addr } = NodeAddr::parse(s)?;
        Ok(PeerInfo::new(PeerId::from_node(id), addr))
    }
}

impl From<NodeAddr> for PeerInfo {
    fn from(n: NodeAddr) -> Self {
        PeerInfo::new(PeerId::from_node(n.id), n.addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_identities_are_distinct_and_stable() {
        let a = GossipIdentity::from_validator(0).node_id();
        let b = GossipIdentity::from_validator(1).node_id();
        assert_ne!(a, b);
        assert_eq!(a, GossipIdentity::from_validator(0).node_id());
        assert_eq!(PeerId::from_validator(0).node_id(), a);
    }

    #[test]
    fn peer_info_parses_node_ids_only() {
        let id = GossipIdentity::from_validator(2).node_id();
        let parsed = PeerInfo::parse(&format!("{id}@127.0.0.1:9002")).unwrap();
        assert_eq!(parsed.id.node_id(), id);
        assert!(PeerInfo::parse("2@127.0.0.1:9002").is_err());
    }
}
