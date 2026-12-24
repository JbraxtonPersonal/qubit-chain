//! Discovery I/O glue: turns [`PeerBook`] policy decisions into real encrypted
//! dials and processes inbound peer-exchange messages.
//!
//! Every discovered peer is dialed through the exact same ML-KEM handshake as a
//! bootstrap peer ([`establish_outbound`]); discovery introduces no
//! unauthenticated or plaintext path. The pure policy (validation, rate limits,
//! connection budget, dial selection) lives in [`crate::peerbook`].

use std::collections::HashSet;
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use crate::identity::{GossipIdentity, PeerId, PeerInfo};
use crate::node_identity::NodeId;
use crate::peerbook::PeerBook;
use crate::NetworkMessage;

use super::connection::{establish_outbound, push_peer, spawn_reader, PeerConnection};

const DIAL_RETRY_DELAY: Duration = Duration::from_millis(200);

/// Attempts for an initial bootstrap dial: a freshly launched peer may not be
/// listening yet, so retry for a while (~12s).
pub(crate) const BOOTSTRAP_DIAL_ATTEMPTS: u32 = 60;

/// Attempts for a discovered/reconnect dial: single-shot, because the periodic
/// reconnect tick will retry known-but-unconnected peers anyway. This avoids
/// stacking long-lived retry threads for transiently unreachable peers.
const DISCOVERED_DIAL_ATTEMPTS: u32 = 1;

/// Shared context that both reader threads and the maintenance thread use to
/// drive discovery against a single node's connection state.
pub(crate) struct Discovery {
    identity: GossipIdentity,
    peers_store: Arc<Mutex<Vec<PeerConnection>>>,
    book: Arc<Mutex<PeerBook>>,
    app_tx: Sender<NetworkMessage>,
    alive: Arc<AtomicBool>,
    max_connections: usize,
    /// When set, only these nodes may deliver consensus messages to the app.
    consensus_senders: RwLock<Option<HashSet<NodeId>>>,
    /// Peers with a dial thread currently in progress, so concurrent triggers
    /// (inbound announce + reconnect tick) never stack duplicate attempts.
    in_flight: Mutex<HashSet<PeerId>>,
}

/// Fill in a peer's own address from the connection it is speaking on.
///
/// A server that listens on every interface announces itself as `0.0.0.0`,
/// which nobody can dial. Left like that, only the seeds an operator typed in
/// would ever be known to anyone.
fn with_seen_address(mut entries: Vec<PeerInfo>, from: NodeId, seen: IpAddr) -> Vec<PeerInfo> {
    for entry in &mut entries {
        if entry.id.node_id() == from && entry.addr.ip().is_unspecified() {
            entry.addr.set_ip(seen.to_canonical());
        }
    }
    entries
}

impl Discovery {
    pub(crate) fn new(
        identity: GossipIdentity,
        peers_store: Arc<Mutex<Vec<PeerConnection>>>,
        book: Arc<Mutex<PeerBook>>,
        app_tx: Sender<NetworkMessage>,
        alive: Arc<AtomicBool>,
        max_connections: usize,
        consensus_senders: Option<HashSet<NodeId>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity,
            peers_store,
            book,
            app_tx,
            alive,
            max_connections,
            consensus_senders: RwLock::new(consensus_senders),
            in_flight: Mutex::new(HashSet::new()),
        })
    }

    /// Replace who may deliver consensus messages. The set changes as
    /// validators join and leave, so it cannot be fixed at startup.
    pub(crate) fn set_consensus_senders(&self, ids: HashSet<NodeId>) {
        *self
            .consensus_senders
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ids);
    }

    fn connected_ids(&self) -> Vec<PeerId> {
        self.peers_store
            .lock()
            .map(|peers| {
                peers
                    .iter()
                    .filter_map(|p| p.peer_node_id())
                    .map(PeerId::from_node)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn connected_count(&self) -> usize {
        self.peers_store.lock().map(|p| p.len()).unwrap_or(0)
    }

    /// Route a decoded gossip message. Peer-exchange is consumed here (kept off
    /// the application inbox); everything else is delivered to the app. Returns
    /// false only when the app receiver is gone (reader should stop).
    pub(crate) fn route_inbound(
        self: &Arc<Self>,
        msg: NetworkMessage,
        from: NodeId,
        remote_ip: IpAddr,
    ) -> bool {
        if matches!(msg, NetworkMessage::Consensus(_)) {
            let senders = self
                .consensus_senders
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(allowed) = senders.as_ref() {
                if !allowed.contains(&from) {
                    // Not an error for the connection: the peer may be a plain
                    // full node. The message just never reaches the engine.
                    return true;
                }
            }
        }
        match msg {
            NetworkMessage::PeerAnnounce(entries) => {
                self.handle_announce(with_seen_address(entries, from, remote_ip));
                true
            }
            other => self.app_tx.send(other).is_ok(),
        }
    }

    fn handle_announce(self: &Arc<Self>, entries: Vec<PeerInfo>) {
        let learned = match self.book.lock() {
            Ok(mut book) => book.merge_announce(&entries),
            Err(_) => return,
        };
        for peer in learned {
            self.dial(peer, DISCOVERED_DIAL_ATTEMPTS, true);
        }
    }

    /// The peer list we advertise (includes ourselves so peers learn our
    /// dialable address; inbound sockets only expose ephemeral ports).
    pub(crate) fn announce_message(&self) -> Option<NetworkMessage> {
        self.book
            .lock()
            .ok()
            .map(|book| NetworkMessage::PeerAnnounce(book.entries_for_share()))
    }

    /// Fill open connection slots from known-but-unconnected peers.
    pub(crate) fn reconnect_tick(self: &Arc<Self>) {
        let connected = self.connected_ids();
        let candidates = match self.book.lock() {
            Ok(book) => book.dial_candidates(&connected),
            Err(_) => return,
        };
        for peer in candidates {
            if self.connected_count() >= self.max_connections {
                break;
            }
            self.dial(peer, DISCOVERED_DIAL_ATTEMPTS, true);
        }
    }

    /// Spawn a deduplicated, budget-checked encrypted dial to `peer`.
    ///
    /// `respect_order` applies the "lower id dials higher" rule used for peers
    /// learned through discovery, where the other side will dial us and a second
    /// session would be wasted. It is off for operator-configured bootstrap
    /// peers: a new node only knows its seeds, and the seeds do not know it yet,
    /// so if the newcomer's id sorted higher nobody would ever dial.
    pub(crate) fn dial(self: &Arc<Self>, peer: PeerInfo, attempts: u32, respect_order: bool) {
        if respect_order && self.identity.peer_id() >= peer.id {
            return;
        }
        if self.connected_count() >= self.max_connections {
            return;
        }
        if self.connected_ids().contains(&peer.id) {
            return;
        }
        {
            let mut in_flight = match self.in_flight.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            if !in_flight.insert(peer.id) {
                return;
            }
        }

        let this = Arc::clone(self);
        thread::spawn(move || {
            this.dial_blocking(peer, attempts);
            if let Ok(mut in_flight) = this.in_flight.lock() {
                in_flight.remove(&peer.id);
            }
        });
    }

    fn dial_blocking(self: &Arc<Self>, peer: PeerInfo, attempts: u32) {
        let attempts = attempts.max(1);
        for attempt in 0..attempts {
            if !self.alive.load(Ordering::SeqCst) {
                return;
            }
            if self.connected_ids().contains(&peer.id)
                || self.connected_count() >= self.max_connections
            {
                return;
            }
            match TcpStream::connect(peer.addr) {
                Ok(stream) => {
                    match establish_outbound(stream, &self.identity, &peer.id.node_id()) {
                        Ok(conn) => {
                            self.register_connection(conn);
                            return;
                        }
                        Err(e) => {
                            // Handshake failure (e.g. bad/mismatched keys) is not
                            // retryable and must never fall back to a weaker path.
                            tracing::warn!(
                                local = %self.identity.node_id(),
                                peer = %peer.id,
                                error = ?e,
                                "gossip handshake failed (outbound)"
                            );
                            return;
                        }
                    }
                }
                Err(_) if attempt + 1 < attempts => thread::sleep(DIAL_RETRY_DELAY),
                Err(_) => {}
            }
        }
    }

    /// Register an already-established inbound connection (post-handshake).
    pub(crate) fn register_inbound(self: &Arc<Self>, conn: PeerConnection) {
        self.register_connection(conn);
    }

    fn register_connection(self: &Arc<Self>, conn: PeerConnection) {
        let Ok(reader_stream) = conn.stream.try_clone() else {
            return;
        };
        let peer_id = conn.peer_node_id();
        spawn_reader(Arc::clone(self), reader_stream, Arc::clone(&conn.session));
        push_peer(
            &self.peers_store,
            conn,
            self.max_connections,
            self.identity.node_id(),
        );
        tracing::info!(peer = ?peer_id, "gossip peer connected");
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn a_peer_announcing_every_interface_is_known_by_where_it_connects_from() {
        let speaker = PeerId::from_validator(1);
        let other = PeerId::from_validator(2);
        let any = "0.0.0.0:9400".parse().unwrap();
        let entries = vec![PeerInfo::new(speaker, any), PeerInfo::new(other, any)];
        let seen: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        let fixed = with_seen_address(entries, speaker.node_id(), seen);
        assert_eq!(fixed[0].addr, "203.0.113.5:9400".parse().unwrap());
        // It can only speak for itself.
        assert_eq!(fixed[1].addr, any);
    }

    #[test]
    fn a_real_address_is_left_alone() {
        let speaker = PeerId::from_validator(1);
        let real = PeerInfo::new(speaker, "198.51.100.7:9400".parse().unwrap());
        let seen: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(
            with_seen_address(vec![real], speaker.node_id(), seen),
            [real]
        );
    }
}
