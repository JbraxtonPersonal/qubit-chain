//! Peer book: the known-peer set and the pure discovery policy.
//!
//! This module is deliberately I/O-free so the discovery *policy* (validation,
//! rate limiting, connection budget, dial selection) is unit-testable without
//! sockets. The gossip layer (`gossip::discovery`) drives the actual TCP dials
//! from the decisions made here.

use std::collections::HashMap;
use std::net::SocketAddr;

use crate::identity::{PeerId, PeerInfo};

/// Default upper bound on simultaneous peer connections.
///
/// The 4-validator testnet needs only 3 connections; 32 leaves headroom for a
/// small multi-validator network without unbounded fan-out if a node discovers
/// many addresses. Tunable via `--max-peers`.
pub const DEFAULT_MAX_CONNECTIONS: usize = 32;

/// Cap on how many *new* peers a single peer-exchange message may add. Bounds
/// the cost of a peer flooding us with addresses in one announce (basic
/// anti-spam; full Sybil resistance is out of scope for Phase 1 because
/// validator-set membership is governed separately).
const MAX_NEW_PEERS_PER_EXCHANGE: usize = 8;

/// Hard cap on total known addresses, so a long-running node cannot have its
/// book grown without bound by repeated exchanges.
const MAX_KNOWN_PEERS: usize = 1024;

pub struct PeerBook {
    self_id: PeerId,
    self_addr: SocketAddr,
    max_connections: usize,
    known: HashMap<PeerId, SocketAddr>,
}

impl PeerBook {
    pub fn new(
        self_id: PeerId,
        self_addr: SocketAddr,
        max_connections: usize,
        bootstrap: &[PeerInfo],
    ) -> Self {
        let mut book = Self {
            self_id,
            self_addr,
            // At least one connection must be allowed or the node is useless.
            max_connections: max_connections.max(1),
            known: HashMap::new(),
        };
        for peer in bootstrap {
            book.insert(*peer);
        }
        book
    }

    pub fn max_connections(&self) -> usize {
        self.max_connections
    }

    pub fn known_count(&self) -> usize {
        self.known.len()
    }

    /// Sorted known peer ids (deterministic, for diagnostics/tests).
    pub fn known_peers(&self) -> Vec<PeerInfo> {
        let mut peers: Vec<PeerInfo> = self
            .known
            .iter()
            .map(|(id, addr)| PeerInfo::new(*id, *addr))
            .collect();
        peers.sort_by_key(|p| p.id);
        peers
    }

    pub fn known_ids(&self) -> Vec<PeerId> {
        let mut ids: Vec<PeerId> = self.known.keys().copied().collect();
        ids.sort();
        ids
    }

    /// Minimal sanity check on an advertised peer before we trust/store it.
    fn is_acceptable(&self, peer: &PeerInfo) -> bool {
        if peer.id == self.self_id {
            return false;
        }
        // Any node id is acceptable: the network is open, and a peer only gets a
        // session by proving it holds the key behind the id in the handshake.
        // Flooding is bounded by the per-exchange and total caps below instead.
        if peer.addr.port() == 0 || peer.addr.ip().is_unspecified() {
            return false;
        }
        true
    }

    /// Insert/refresh a known peer. Returns true only when it is newly added.
    pub fn insert(&mut self, peer: PeerInfo) -> bool {
        if !self.is_acceptable(&peer) {
            return false;
        }
        let is_new = !self.known.contains_key(&peer.id);
        if is_new && self.known.len() >= MAX_KNOWN_PEERS {
            return false;
        }
        self.known.insert(peer.id, peer.addr);
        is_new
    }

    /// Merge a peer-exchange payload, returning the peers newly learned (capped
    /// per exchange). Only genuinely new peers count toward the cap; refreshing
    /// a known address is always allowed.
    pub fn merge_announce(&mut self, entries: &[PeerInfo]) -> Vec<PeerInfo> {
        let mut added = Vec::new();
        for peer in entries {
            if added.len() >= MAX_NEW_PEERS_PER_EXCHANGE {
                break;
            }
            if self.insert(*peer) {
                added.push(*peer);
            }
        }
        added
    }

    /// The address book we share with peers, including ourselves so peers learn
    /// our dialable listen address (inbound sockets only expose ephemeral ports).
    pub fn entries_for_share(&self) -> Vec<PeerInfo> {
        let mut entries = Vec::with_capacity(self.known.len() + 1);
        entries.push(PeerInfo::new(self.self_id, self.self_addr));
        entries.extend(
            self.known
                .iter()
                .map(|(id, addr)| PeerInfo::new(*id, *addr)),
        );
        entries
    }

    /// Known peers we should dial: not already connected, and eligible under the
    /// "lower id dials higher" rule that guarantees one session per pair. The
    /// caller still enforces `max_connections` when actually connecting.
    pub fn dial_candidates(&self, connected: &[PeerId]) -> Vec<PeerInfo> {
        let mut out: Vec<PeerInfo> = self
            .known
            .iter()
            .filter(|(id, _)| !connected.contains(id))
            .filter(|(id, _)| self.self_id < **id)
            .map(|(id, addr)| PeerInfo::new(*id, *addr))
            .collect();
        out.sort_by_key(|p| p.id);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
    }

    fn peer(id: u8, port: u16) -> PeerInfo {
        PeerInfo::new(PeerId::from_validator(id), addr(port))
    }

    fn book() -> PeerBook {
        PeerBook::new(
            PeerId::from_validator(0),
            addr(9000),
            DEFAULT_MAX_CONNECTIONS,
            &[],
        )
    }

    #[test]
    fn rejects_self_and_bad_addr() {
        let mut b = book();
        assert!(!b.insert(peer(0, 9001)), "must reject self id");
        assert!(
            !b.insert(PeerInfo::new(PeerId::from_validator(1), addr(0))),
            "must reject port 0"
        );
        assert!(
            !b.insert(PeerInfo::new(
                PeerId::from_validator(1),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9001)
            )),
            "must reject unspecified ip"
        );
        assert_eq!(b.known_count(), 0);
    }

    #[test]
    fn insert_is_new_only_once() {
        let mut b = book();
        assert!(b.insert(peer(1, 9001)));
        assert!(!b.insert(peer(1, 9099)), "refresh is not 'new'");
        assert_eq!(b.known_count(), 1);
    }

    #[test]
    fn merge_announce_rate_limits_new_peers() {
        let mut b = book();
        // The network is open, so the only brake on a peer flooding us with
        // addresses is the per-exchange cap.
        let flood: Vec<PeerInfo> = (1..=15).map(|i| peer(i, 9000 + i as u16)).collect();
        let added = b.merge_announce(&flood);
        assert_eq!(added.len(), MAX_NEW_PEERS_PER_EXCHANGE);
        assert_eq!(b.known_count(), MAX_NEW_PEERS_PER_EXCHANGE);
    }

    #[test]
    fn dial_candidates_respect_lower_dials_higher() {
        // Node ids sort by hash, not by validator index, so find the low, middle
        // and high ids first. The middle node dials only the higher one.
        let mut ids = [1u8, 2, 3];
        ids.sort_by_key(|&i| PeerId::from_validator(i));
        let (low, mid, high) = (ids[0], ids[1], ids[2]);
        let b = PeerBook::new(
            PeerId::from_validator(mid),
            addr(9002),
            DEFAULT_MAX_CONNECTIONS,
            &[peer(low, 9000), peer(high, 9003)],
        );
        let cands = b.dial_candidates(&[]);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].id, PeerId::from_validator(high));

        // If already connected to the higher peer, no candidates remain.
        assert!(b
            .dial_candidates(&[PeerId::from_validator(high)])
            .is_empty());
    }

    #[test]
    fn share_list_includes_self() {
        let mut b = book();
        b.insert(peer(1, 9001));
        let shared = b.entries_for_share();
        assert!(
            shared.iter().any(|p| p.id == PeerId::from_validator(0)),
            "must advertise self"
        );
        assert!(shared.iter().any(|p| p.id == PeerId::from_validator(1)));
    }
}
