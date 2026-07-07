//! Validator identity for encrypted gossip.

use qubit_core::validator_keys::{validator_kem_keypair, validator_keypair};
use qubit_crypto::{DsaKeypair, KemKeypair};
use std::net::SocketAddr;

/// Local validator identity: ML-DSA for handshake auth, ML-KEM for transport.
#[derive(Clone)]
pub struct GossipIdentity {
    pub validator_id: u8,
    pub kem: KemKeypair,
    pub dsa: DsaKeypair,
}

impl GossipIdentity {
    pub fn from_validator(validator_id: u8) -> Self {
        Self {
            validator_id,
            kem: validator_kem_keypair(validator_id),
            dsa: validator_keypair(validator_id),
        }
    }
}

/// A configured gossip peer (address + validator id for key lookup).
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    pub validator_id: u8,
}

/// Map peer gossip addresses to validator ids for the standard 4-validator testnet
/// (ascending id, excluding `validator_id`).
pub fn peers_for_testnet(validator_id: u8, peer_addrs: Vec<SocketAddr>) -> Vec<PeerInfo> {
    // Isolated startup with zero peers is legitimate: a node recovering from its
    // own durable state must be able to boot and serve that state even when no
    // peers are reachable yet (crash recovery, cold start of the first node).
    if peer_addrs.is_empty() {
        return Vec::new();
    }
    let ids: Vec<u8> = (0..4u8).filter(|&id| id != validator_id).collect();
    assert_eq!(
        ids.len(),
        peer_addrs.len(),
        "peer address count must match validator set (or be empty for isolated start)"
    );
    ids.into_iter()
        .zip(peer_addrs)
        .map(|(validator_id, addr)| PeerInfo { validator_id, addr })
        .collect()
}
