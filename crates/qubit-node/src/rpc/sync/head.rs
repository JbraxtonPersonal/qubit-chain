//! Peer-head gathering and ordering for catch-up (pure, no I/O).
//!
//! # Why there is no "agreement gate"
//! Every fetched block is independently certificate-verified when applied
//! ([`ConsensusEngine::catch_up_block`]): it must carry a supermajority of valid
//! validator precommits and reproduce the claimed state root. A single peer
//! therefore *cannot* fabricate a chain this node would accept — the chain is
//! self-certifying. So safety does not depend on multiple peers agreeing before
//! we sync; it comes from verification. Requiring corroboration before making
//! progress would instead *break liveness* (e.g. a lagging node could not catch
//! up from the one peer that just finalized ahead of it).
//!
//! What multiple peers buy us is *liveness robustness*: we try the most-advanced
//! peers first and, if any serves an unverifiable or non-linking block, we move
//! on to another peer rather than trusting it or resetting our own chain.

use std::net::SocketAddr;

/// A peer's advertised finalized head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerHead {
    pub peer: SocketAddr,
    pub height: u64,
    pub state_root: [u8; 32],
}

/// Peers that can advance us beyond `local_height`, most-advanced first.
///
/// Each entry is `(peer, that peer's finalized height)`: the caller drains a
/// peer up to its own head, verifying every block. Ordering most-advanced-first
/// means an honest majority (which shares the real tip) is tried before a peer
/// that is merely behind, and bounds the cost of any peer that over-claims a
/// height it cannot actually back with verifiable blocks.
pub fn syncable_peers(heads: &[PeerHead], local_height: u64) -> Vec<(SocketAddr, u64)> {
    let mut ahead: Vec<(SocketAddr, u64)> = heads
        .iter()
        .filter(|h| h.height > local_height)
        .map(|h| (h.peer, h.height))
        .collect();
    // Most-advanced first; stable so equal-height peers keep gather order.
    ahead.sort_by(|a, b| b.1.cmp(&a.1));
    ahead
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn head(port: u16, height: u64) -> PeerHead {
        PeerHead {
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            height,
            state_root: [0u8; 32],
        }
    }

    #[test]
    fn empty_when_no_peers() {
        assert!(syncable_peers(&[], 0).is_empty());
    }

    #[test]
    fn excludes_peers_at_or_below_local() {
        let heads = [head(1, 5), head(2, 5), head(3, 4)];
        assert!(syncable_peers(&heads, 5).is_empty());
    }

    #[test]
    fn single_peer_ahead_is_syncable() {
        // The exact case a strict agreement gate would deadlock: one proposer
        // finalized ahead of the rest and must still be catchable.
        let heads = [head(1, 11), head(2, 10), head(3, 10)];
        let peers = syncable_peers(&heads, 10);
        assert_eq!(peers, vec![(heads[0].peer, 11)]);
    }

    #[test]
    fn orders_most_advanced_first() {
        let heads = [head(1, 12), head(2, 50), head(3, 30)];
        let peers = syncable_peers(&heads, 5);
        let heights: Vec<u64> = peers.iter().map(|(_, h)| *h).collect();
        assert_eq!(heights, vec![50, 30, 12]);
    }
}
