//! Validator identity for encrypted gossip.

use qubit_consensus::keys::{validator_keypair, validator_kem_keypair};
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
    let ids: Vec<u8> = (0..4u8).filter(|&id| id != validator_id).collect();
    assert_eq!(
        ids.len(),
        peer_addrs.len(),
        "peer address count must match validator set"
    );
    ids.into_iter()
        .zip(peer_addrs)
        .map(|(validator_id, addr)| PeerInfo { validator_id, addr })
        .collect()
}
