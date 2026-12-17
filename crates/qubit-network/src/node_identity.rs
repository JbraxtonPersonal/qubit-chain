//! Network identity for any node, validator or not.
//!
//! The original gossip layer ties a peer's identity to its validator index
//! (0..4), which caps the network at four fixed machines. A `NodeId` is derived
//! from a node's own signing key instead, so anyone can join the network
//! without being assigned a number, and whether a node may *validate* becomes a
//! separate decision made by the consensus layer.

use std::fmt;
use std::str::FromStr;

use qubit_crypto::{hash256, DsaKeypair, DsaPublicKey, DSA_SEED_LEN};

/// Domain separator so a node id can never collide with another hash of the
/// same public key (an account address, for example).
const NODE_ID_DOMAIN: &[u8] = b"qubit-node-id/v1";

pub const NODE_ID_LEN: usize = 32;

/// Identity of a node on the network: SHA3-256 of its ML-DSA public key.
///
/// Hashing keeps the id short enough to put in a bootstrap address while still
/// binding it to exactly one key, so a dialer that knows the id can check the
/// key a peer presents.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; NODE_ID_LEN]);

impl NodeId {
    pub fn from_public_key(pk: &DsaPublicKey) -> Self {
        let mut input = Vec::with_capacity(NODE_ID_DOMAIN.len() + pk.0.len());
        input.extend_from_slice(NODE_ID_DOMAIN);
        input.extend_from_slice(&pk.0);
        NodeId(hash256(&input))
    }

    pub fn as_bytes(&self) -> &[u8; NODE_ID_LEN] {
        &self.0
    }

    /// Rebuild an id from its raw bytes, e.g. off the wire. Any 32 bytes are a
    /// well-formed id; whether a key exists behind it is proven by the handshake.
    pub fn from_bytes(bytes: [u8; NODE_ID_LEN]) -> Self {
        NodeId(bytes)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

impl FromStr for NodeId {
    type Err = String;

    /// Parse the 64-character lowercase or uppercase hex form.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.len() != NODE_ID_LEN * 2 {
            return Err(format!(
                "node id must be {} hex characters, got {}",
                NODE_ID_LEN * 2,
                s.len()
            ));
        }
        let mut out = [0u8; NODE_ID_LEN];
        for (i, byte) in out.iter_mut().enumerate() {
            // `get` rather than slicing: a multi-byte UTF-8 character in the
            // input would otherwise panic on a non-boundary index.
            let pair = s
                .get(i * 2..i * 2 + 2)
                .ok_or_else(|| "node id contains a non-hex character".to_string())?;
            *byte = u8::from_str_radix(pair, 16)
                .map_err(|_| "node id contains a non-hex character".to_string())?;
        }
        Ok(NodeId(out))
    }
}

/// A node's long-term signing key. Session keys are ephemeral, so this is the
/// only secret a node needs to keep across restarts.
#[derive(Clone)]
pub struct NodeIdentity {
    dsa: DsaKeypair,
}

impl NodeIdentity {
    pub fn generate() -> Self {
        Self {
            dsa: DsaKeypair::generate(),
        }
    }

    pub fn from_seed(seed: [u8; DSA_SEED_LEN]) -> Self {
        Self {
            dsa: DsaKeypair::from_seed(seed),
        }
    }

    /// Secret seed for the key file. Handle with care.
    pub fn seed(&self) -> [u8; DSA_SEED_LEN] {
        self.dsa.seed()
    }

    pub fn public_key(&self) -> &DsaPublicKey {
        &self.dsa.public
    }

    pub fn node_id(&self) -> NodeId {
        NodeId::from_public_key(&self.dsa.public)
    }

    pub(crate) fn sign(&self, message: &[u8]) -> qubit_crypto::DsaSignature {
        self.dsa.sign(message)
    }
}

/// A peer to dial: the id it must prove it holds, and where to reach it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeAddr {
    pub id: NodeId,
    pub addr: std::net::SocketAddr,
}

impl NodeAddr {
    /// Parse `nodeid@host:port`, e.g. `ab12…ef@203.0.113.7:9001`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (id_str, addr_str) = s
            .split_once('@')
            .ok_or_else(|| format!("peer must be nodeid@addr, got `{s}`"))?;
        let id = NodeId::from_str(id_str)?;
        let addr = addr_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid peer address in `{s}`: {e}"))?;
        Ok(NodeAddr { id, addr })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_is_stable_for_a_seed() {
        let a = NodeIdentity::from_seed([7u8; DSA_SEED_LEN]);
        let b = NodeIdentity::from_seed([7u8; DSA_SEED_LEN]);
        assert_eq!(a.node_id(), b.node_id());
    }

    #[test]
    fn different_keys_give_different_ids() {
        let a = NodeIdentity::from_seed([1u8; DSA_SEED_LEN]);
        let b = NodeIdentity::from_seed([2u8; DSA_SEED_LEN]);
        assert_ne!(a.node_id(), b.node_id());
    }

    #[test]
    fn display_and_parse_roundtrip() {
        let id = NodeIdentity::generate().node_id();
        let text = id.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(NodeId::from_str(&text).unwrap(), id);
        assert_eq!(NodeId::from_str(&text.to_uppercase()).unwrap(), id);
    }

    #[test]
    fn parse_rejects_malformed_ids() {
        assert!(NodeId::from_str("").is_err());
        assert!(NodeId::from_str("abcd").is_err());
        assert!(NodeId::from_str(&"zz".repeat(32)).is_err());
        assert!(
            NodeId::from_str(&"é".repeat(32)).is_err(),
            "multi-byte input must not panic"
        );
        assert!(NodeId::from_str(&"a".repeat(65)).is_err());
    }

    #[test]
    fn node_addr_parses_and_rejects_bad_input() {
        let id = NodeIdentity::generate().node_id();
        let parsed = NodeAddr::parse(&format!("{id}@203.0.113.7:9001")).unwrap();
        assert_eq!(parsed.id, id);
        assert_eq!(parsed.addr.port(), 9001);

        assert!(NodeAddr::parse("no-at-sign").is_err());
        assert!(NodeAddr::parse(&format!("{id}@not-an-address")).is_err());
        assert!(
            NodeAddr::parse("2@127.0.0.1:9002").is_err(),
            "legacy validator ids are not node ids"
        );
    }
}
