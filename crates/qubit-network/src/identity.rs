//! Validator identity for encrypted gossip, plus the network-level peer identity.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use qubit_core::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
use qubit_crypto::{DsaKeypair, KemKeypair};

/// Opaque network identity of a peer.
///
/// Today a peer's identity is exactly its validator id (its handshake keys are
/// derived from it), so `PeerId` wraps a `u8`. It is deliberately opaque so that
/// a future per-node network keypair (decoupling network membership from the
/// validator set) can replace the inner representation without touching the
/// discovery/peer-book code that only moves `PeerId`s around.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(u8);

impl PeerId {
    pub fn from_validator(id: u8) -> Self {
        PeerId(id)
    }

    /// The validator id backing this peer identity.
    ///
    /// Valid only while network identity == validator identity (Phase 1). When
    /// non-validator peers exist this becomes `Option<u8>`.
    pub fn validator_id(&self) -> u8 {
        self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Local validator identity: ML-DSA for handshake auth, ML-KEM for transport.
#[derive(Clone)]
pub struct GossipIdentity {
    pub validator_id: u8,
    pub kem: KemKeypair,
    pub dsa: DsaKeypair,
}

impl GossipIdentity {
    pub fn new(validator_id: u8, dsa: DsaKeypair, kem: KemKeypair) -> Self {
        Self {
            validator_id,
            kem,
            dsa,
        }
    }

    /// Dev/test identity with deterministic keys (`--dev-keys`).
    pub fn from_validator(validator_id: u8) -> Self {
        Self::new(
            validator_id,
            dev_validator_keypair(validator_id),
            dev_validator_kem_keypair(validator_id),
        )
    }

    pub fn peer_id(&self) -> PeerId {
        PeerId::from_validator(self.validator_id)
    }
}

/// A gossip peer: a network address plus the peer id needed to key the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    pub id: PeerId,
}

impl PeerInfo {
    pub fn new(id: PeerId, addr: SocketAddr) -> Self {
        Self { addr, id }
    }

    /// Parse a bootstrap peer in `id@addr` form, e.g. `2@127.0.0.1:9002`.
    ///
    /// The id is required because the outbound handshake must know which peer
    /// key to encapsulate to before it can connect (see `session`).
    pub fn parse(s: &str) -> Result<Self, String> {
        let (id_str, addr_str) = s
            .split_once('@')
            .ok_or_else(|| format!("bootstrap peer must be id@addr, got `{s}`"))?;
        let id: u8 = id_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid peer id in `{s}`"))?;
        let addr = SocketAddr::from_str(addr_str.trim())
            .map_err(|e| format!("invalid peer address in `{s}`: {e}"))?;
        Ok(PeerInfo::new(PeerId::from_validator(id), addr))
    }
}

/// Map peer gossip addresses to peer ids for the standard 4-validator testnet
/// (ascending id, excluding `validator_id`).
///
/// DEPRECATED shape: this positional mapping backs the legacy `--peers` flag,
/// where a full, ordered address list implies the validator ids. New callers
/// should use explicit `id@addr` bootstrap peers (`PeerInfo::parse`) instead.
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
        .map(|(id, addr)| PeerInfo::new(PeerId::from_validator(id), addr))
        .collect()
}
