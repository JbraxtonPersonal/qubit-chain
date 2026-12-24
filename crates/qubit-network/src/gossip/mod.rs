//! TCP gossip node with ML-KEM encrypted transport.
//!
//! Split by concern to keep any one file small:
//! - [`connection`] — handshake, framing I/O, reader thread, peer registry.
//! - [`broadcast`]  — concurrent fan-out with failed-peer pruning.
//! - [`discovery`]  — peer-exchange dials/announces driven by the peer book.
//!
//! This module owns the public [`GossipNode`] API and the accept/dial wiring.

mod broadcast;
mod connection;
mod discovery;

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use qubit_consensus::message::ConsensusMessage;
use qubit_core::transaction::SignedTransaction;

use crate::identity::{GossipIdentity, PeerId, PeerInfo};
use crate::node_identity::NodeId;
use crate::peerbook::PeerBook;
use crate::transport::TransportError;
use crate::NetworkMessage;

use broadcast::broadcast_to_peers;
use connection::{establish_inbound, PeerConnection};
use discovery::{Discovery, BOOTSTRAP_DIAL_ATTEMPTS};

/// How often a node re-advertises its peer book and refills open connection
/// slots. Short enough to converge discovery quickly on a small testnet without
/// generating meaningful traffic.
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(3);

/// TCP gossip node with ML-KEM encrypted transport.
pub struct GossipNode {
    inbound: Receiver<NetworkMessage>,
    outbound: Sender<NetworkMessage>,
    peers: Arc<Mutex<Vec<PeerConnection>>>,
    book: Arc<Mutex<PeerBook>>,
    alive: Arc<AtomicBool>,
    discovery: Arc<Discovery>,
}

impl Drop for GossipNode {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
    }
}

impl GossipNode {
    /// Bind a gossip node.
    ///
    /// `bootstrap` is the small seed set of `id@addr` peers to connect to first;
    /// the wider network is learned from them via peer exchange. `max_connections`
    /// bounds simultaneous peer connections (see [`crate::peerbook`]).
    pub fn bind(
        identity: GossipIdentity,
        listen: SocketAddr,
        bootstrap: Vec<PeerInfo>,
        max_connections: usize,
    ) -> Result<Self, TransportError> {
        Self::bind_with_consensus_senders(identity, listen, bootstrap, max_connections, None)
    }

    /// Like [`GossipNode::bind`], but only the given nodes may deliver consensus
    /// messages to the application; consensus messages from any other peer are
    /// dropped before they reach the engine. Any node can connect and relay
    /// transactions, but only validators should be able to steer consensus.
    /// `None` accepts consensus messages from everyone (tests).
    pub fn bind_with_consensus_senders(
        identity: GossipIdentity,
        listen: SocketAddr,
        bootstrap: Vec<PeerInfo>,
        max_connections: usize,
        consensus_senders: Option<Vec<NodeId>>,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(listen)?;
        listener.set_nonblocking(true)?;

        let (app_tx, app_rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::channel();
        let peers_store: Arc<Mutex<Vec<PeerConnection>>> = Arc::new(Mutex::new(Vec::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let book = Arc::new(Mutex::new(PeerBook::new(
            identity.peer_id(),
            listen,
            max_connections,
            &bootstrap,
        )));

        let discovery = Discovery::new(
            identity.clone(),
            Arc::clone(&peers_store),
            Arc::clone(&book),
            app_tx,
            Arc::clone(&alive),
            max_connections,
            consensus_senders.map(|ids| ids.into_iter().collect()),
        );

        Self::spawn_writer(Arc::clone(&peers_store), Arc::clone(&alive), out_rx);
        Self::spawn_acceptor(
            listener,
            identity,
            Arc::clone(&discovery),
            Arc::clone(&alive),
        );

        // Initial bootstrap dials (long retry: peers may still be starting up).
        for peer in bootstrap {
            discovery.dial(peer, BOOTSTRAP_DIAL_ATTEMPTS, false);
        }

        Self::spawn_discovery(Arc::clone(&discovery), out_tx.clone(), Arc::clone(&alive));

        Ok(Self {
            inbound: app_rx,
            outbound: out_tx,
            peers: peers_store,
            book,
            alive,
            discovery,
        })
    }

    /// Replace the nodes allowed to deliver consensus messages to the
    /// application. Call it whenever the validator set changes; a node that
    /// was bound with `None` (accept everyone) starts filtering from here on.
    pub fn set_consensus_senders(&self, ids: Vec<NodeId>) {
        self.discovery
            .set_consensus_senders(ids.into_iter().collect());
    }

    fn spawn_writer(
        peers: Arc<Mutex<Vec<PeerConnection>>>,
        alive: Arc<AtomicBool>,
        out_rx: Receiver<NetworkMessage>,
    ) {
        thread::spawn(move || {
            while alive.load(Ordering::SeqCst) {
                match out_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(msg) => broadcast_to_peers(&peers, &msg),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });
    }

    fn spawn_acceptor(
        listener: TcpListener,
        identity: GossipIdentity,
        discovery: Arc<Discovery>,
        alive: Arc<AtomicBool>,
    ) {
        thread::spawn(move || {
            while alive.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => match establish_inbound(stream, &identity) {
                        Ok(conn) => discovery.register_inbound(conn),
                        Err(e) => {
                            tracing::warn!(
                                local = %identity.node_id(),
                                error = ?e,
                                "gossip handshake failed (inbound)"
                            );
                        }
                    },
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });
    }

    /// Periodically advertise our peer book and refill open connection slots so
    /// discovered peers (and reconnects) converge without operator action.
    fn spawn_discovery(
        discovery: Arc<Discovery>,
        announce_out: Sender<NetworkMessage>,
        alive: Arc<AtomicBool>,
    ) {
        thread::spawn(move || {
            while alive.load(Ordering::SeqCst) {
                thread::sleep(DISCOVERY_INTERVAL);
                if !alive.load(Ordering::SeqCst) {
                    break;
                }
                if let Some(msg) = discovery.announce_message() {
                    let _ = announce_out.send(msg);
                }
                discovery.reconnect_tick();
            }
        });
    }

    pub fn broadcast(&self, msg: &NetworkMessage) {
        let _ = self.outbound.send(msg.clone());
    }

    pub fn broadcast_consensus(&self, msg: &ConsensusMessage) {
        self.broadcast(&NetworkMessage::Consensus(msg.clone()));
    }

    pub fn broadcast_transaction(&self, tx: &SignedTransaction) {
        self.broadcast(&NetworkMessage::Transaction(tx.clone()));
    }

    pub fn broadcast_finalized(&self, block: &qubit_core::block::Block) {
        self.broadcast(&NetworkMessage::Finalized(block.clone()));
    }

    pub fn connected_peer_count(&self) -> usize {
        self.peers.lock().map(|p| p.len()).unwrap_or(0)
    }

    /// Node ids of peers with an established encrypted session, sorted.
    ///
    /// The consensus layer maps these to validators; the network layer does not
    /// know which nodes are validators.
    pub fn connected_peer_ids(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self
            .peers
            .lock()
            .map(|peers| peers.iter().filter_map(|p| p.peer_node_id()).collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    /// Peer ids in the discovery book (known dialable peers, connected or not).
    pub fn known_peer_ids(&self) -> Vec<NodeId> {
        self.book
            .lock()
            .map(|book| book.known_ids().iter().map(PeerId::node_id).collect())
            .unwrap_or_default()
    }

    /// Every dialable peer in the discovery book, connected or not.
    pub fn known_peers(&self) -> Vec<PeerInfo> {
        self.book
            .lock()
            .map(|book| book.known_peers())
            .unwrap_or_default()
    }

    /// Count of known dialable peers in the discovery book.
    pub fn known_peer_count(&self) -> usize {
        self.book.lock().map(|book| book.known_count()).unwrap_or(0)
    }

    pub fn wait_for_peers(&self, min: usize, timeout: Duration) -> bool {
        self.wait_for_peers_diag(min, timeout, |_| {})
    }

    /// Wait for encrypted peer connections, logging progress every 5s.
    pub fn wait_for_peers_diag<F>(&self, min: usize, timeout: Duration, mut on_poll: F) -> bool
    where
        F: FnMut(f64),
    {
        let start = Instant::now();
        let mut last_log = Instant::now();
        while start.elapsed() < timeout {
            let count = self.connected_peer_count();
            if count >= min {
                eprintln!(
                    "OK: gossip peers connected ({count} >= {min}, ids={:?})",
                    self.connected_peer_ids()
                );
                return true;
            }
            if last_log.elapsed() >= Duration::from_secs(5) {
                eprintln!(
                    "  still waiting for gossip peers: have {count}/{min} ids={:?} ({:.0}s)",
                    self.connected_peer_ids(),
                    start.elapsed().as_secs_f64()
                );
                on_poll(start.elapsed().as_secs_f64());
                last_log = Instant::now();
            }
            thread::sleep(Duration::from_millis(100));
        }
        eprintln!(
            "TIMEOUT: gossip peers have {}/{} ids={:?} after {:.0}s",
            self.connected_peer_count(),
            min,
            self.connected_peer_ids(),
            timeout.as_secs_f64()
        );
        on_poll(timeout.as_secs_f64());
        false
    }

    pub fn try_recv(&self) -> Option<NetworkMessage> {
        self.inbound.try_recv().ok()
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<NetworkMessage> {
        self.inbound.recv_timeout(timeout).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::Mutex;

    use crate::codec::{decode_frame, encode_frame};
    use crate::identity::{PeerId, PeerInfo};
    use crate::node_handshake::{accept, dial};
    use crate::peerbook::DEFAULT_MAX_CONNECTIONS;
    use crate::session::read_exact;

    /// Gossip integration tests share localhost TCP; run one at a time.
    static GOSSIP_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn gossip_test_guard() -> std::sync::MutexGuard<'static, ()> {
        GOSSIP_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn bind_pair(id_a: u8, id_b: u8) -> (GossipNode, GossipNode, SocketAddr, SocketAddr) {
        let addr_a = ephemeral_addr();
        let addr_b = ephemeral_addr();
        eprintln!("binding gossip pair: v{id_a}@{addr_a} <-> v{id_b}@{addr_b}");
        let node_a = GossipNode::bind(
            GossipIdentity::from_validator(id_a),
            addr_a,
            vec![PeerInfo::new(PeerId::from_validator(id_b), addr_b)],
            DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();
        let node_b = GossipNode::bind(
            GossipIdentity::from_validator(id_b),
            addr_b,
            vec![PeerInfo::new(PeerId::from_validator(id_a), addr_a)],
            DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();
        (node_a, node_b, addr_a, addr_b)
    }

    fn settle_connection() {
        thread::sleep(Duration::from_millis(500));
    }

    fn snapshot_pair(label: &str, id_a: u8, id_b: u8, node_a: &GossipNode, node_b: &GossipNode) {
        eprintln!(
            "\n--- gossip {label} ---\n  \
             v{id_a}: peers={} ids={:?}\n  \
             v{id_b}: peers={} ids={:?}",
            node_a.connected_peer_count(),
            node_a.connected_peer_ids(),
            node_b.connected_peer_count(),
            node_b.connected_peer_ids(),
        );
    }

    fn wait_for_peers_pair(
        id_a: u8,
        id_b: u8,
        node_a: &GossipNode,
        node_b: &GossipNode,
        timeout: Duration,
    ) {
        let ok_a = node_a.wait_for_peers_diag(1, timeout, |_| {
            snapshot_pair("peer-wait poll (a)", id_a, id_b, node_a, node_b);
        });
        let ok_b = node_b.wait_for_peers_diag(1, timeout, |_| {
            snapshot_pair("peer-wait poll (b)", id_a, id_b, node_a, node_b);
        });
        snapshot_pair("after peer-wait", id_a, id_b, node_a, node_b);
        assert!(ok_a, "node v{id_a} failed to connect encrypted gossip peer");
        assert!(ok_b, "node v{id_b} failed to connect encrypted gossip peer");
    }

    fn wait_for_message<F>(
        desc: &str,
        timeout: Duration,
        mut poll: F,
        mut on_poll: impl FnMut(),
    ) -> bool
    where
        F: FnMut() -> bool,
    {
        let start = Instant::now();
        let mut last_log = Instant::now();
        while start.elapsed() < timeout {
            if poll() {
                eprintln!("OK: {desc}");
                return true;
            }
            if last_log.elapsed() >= Duration::from_secs(2) {
                eprintln!(
                    "  still waiting: {desc} ({:.1}s)",
                    start.elapsed().as_secs_f64()
                );
                on_poll();
                last_log = Instant::now();
            }
            thread::sleep(Duration::from_millis(100));
        }
        on_poll();
        eprintln!("TIMEOUT: {desc} after {:.0}s", timeout.as_secs_f64());
        false
    }

    fn drain_inbox(node: &GossipNode, label: &str) -> Vec<NetworkMessage> {
        let mut msgs = Vec::new();
        while let Some(m) = node.try_recv() {
            eprintln!("  {label} inbox: {m:?}");
            msgs.push(m);
        }
        msgs
    }

    fn ephemeral_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    }

    #[test]
    fn local_gossip_transaction() {
        let _guard = gossip_test_guard();

        use qubit_core::account::Address;
        use qubit_core::dev_keypair;
        use qubit_core::transaction::{SignedTransaction, Transaction};

        let (node_a, node_b, _, _) = bind_pair(0, 1);
        wait_for_peers_pair(0, 1, &node_a, &node_b, Duration::from_secs(10));
        settle_connection();

        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx_body = Transaction::transfer(sender.public.0, recipient, 100, 0);
        let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
        let signed = SignedTransaction {
            tx: tx_body,
            signature: sig.0,
        };

        eprintln!(
            "broadcasting tx hash={:02x}{:02x}...",
            signed.hash()[0],
            signed.hash()[1]
        );
        node_a.broadcast_transaction(&signed);

        let got = wait_for_message(
            "transaction delivered to v1",
            Duration::from_secs(10),
            || {
                if let Some(NetworkMessage::Transaction(rx)) = node_b.try_recv() {
                    assert_eq!(rx.hash(), signed.hash());
                    return true;
                }
                false
            },
            || snapshot_pair("tx poll", 0, 1, &node_a, &node_b),
        );
        assert!(got, "transaction gossip did not deliver");
    }

    #[test]
    fn local_gossip_ping_pong() {
        let _guard = gossip_test_guard();

        let (node_a, node_b, _, _) = bind_pair(0, 1);
        wait_for_peers_pair(0, 1, &node_a, &node_b, Duration::from_secs(10));
        settle_connection();

        eprintln!("broadcasting Ping from v0");
        node_a.broadcast(&NetworkMessage::Ping);

        let got_pong = wait_for_message(
            "Pong received at v0",
            Duration::from_secs(10),
            || {
                for msg in drain_inbox(&node_b, "v1") {
                    if msg == NetworkMessage::Ping {
                        eprintln!("v1 replying with Pong");
                        node_b.broadcast(&NetworkMessage::Pong);
                    }
                }
                for msg in drain_inbox(&node_a, "v0") {
                    if msg == NetworkMessage::Pong {
                        return true;
                    }
                }
                false
            },
            || snapshot_pair("ping-pong poll", 0, 1, &node_a, &node_b),
        );
        assert!(got_pong);
    }

    /// Both nodes list each other as bootstrap peers, so each dials the other at
    /// the same moment. They must settle on a single shared session and still
    /// deliver messages in both directions.
    #[test]
    fn mutual_bootstrap_settles_on_one_working_session() {
        let _guard = gossip_test_guard();

        let (node_a, node_b, _, _) = bind_pair(0, 1);
        wait_for_peers_pair(0, 1, &node_a, &node_b, Duration::from_secs(10));
        // Give any losing duplicate time to be torn down before counting.
        thread::sleep(Duration::from_secs(2));

        assert_eq!(
            node_a.connected_peer_count(),
            1,
            "A should keep one session"
        );
        assert_eq!(
            node_b.connected_peer_count(),
            1,
            "B should keep one session"
        );

        node_a.broadcast(&NetworkMessage::Ping);
        let a_to_b = wait_for_message(
            "Ping reaches B over the surviving session",
            Duration::from_secs(10),
            || drain_inbox(&node_b, "b").contains(&NetworkMessage::Ping),
            || {},
        );
        assert!(a_to_b);

        node_b.broadcast(&NetworkMessage::Pong);
        let b_to_a = wait_for_message(
            "Pong reaches A over the same session",
            Duration::from_secs(10),
            || drain_inbox(&node_a, "a").contains(&NetworkMessage::Pong),
            || {},
        );
        assert!(b_to_a);
    }

    /// Any node may connect, but consensus messages only count from nodes on
    /// the allowlist. Other traffic from the same peer still flows.
    #[test]
    fn consensus_messages_from_non_validators_are_dropped() {
        use qubit_consensus::message::ConsensusMessage;
        use qubit_core::consensus_vote::{SignedVote, Vote, VoteType};

        let _guard = gossip_test_guard();
        let addr_a = ephemeral_addr();
        let addr_b = ephemeral_addr();
        // A allows consensus from nobody; B is an ordinary peer to A.
        let node_a = GossipNode::bind_with_consensus_senders(
            GossipIdentity::from_validator(0),
            addr_a,
            vec![PeerInfo::new(PeerId::from_validator(1), addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            Some(Vec::new()),
        )
        .unwrap();
        let node_b = GossipNode::bind(
            GossipIdentity::from_validator(1),
            addr_b,
            vec![PeerInfo::new(PeerId::from_validator(0), addr_a)],
            DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();
        wait_for_peers_pair(0, 1, &node_a, &node_b, Duration::from_secs(10));

        let vote = SignedVote {
            vote: Vote {
                vote_type: VoteType::Prevote,
                height: 1,
                round: 0,
                block_hash: [0u8; 32],
                validator: 1,
            },
            signature: [0u8; qubit_crypto::DSA_SIG_LEN],
        };
        node_b.broadcast(&NetworkMessage::Consensus(ConsensusMessage::Vote(vote)));
        node_b.broadcast(&NetworkMessage::Ping);

        // Ping is sent after the vote on the same ordered connection, so once it
        // arrives the vote has already been handled (and must have been dropped).
        let mut seen = Vec::new();
        let got_ping = wait_for_message(
            "Ping arrives",
            Duration::from_secs(10),
            || {
                seen.extend(drain_inbox(&node_a, "a"));
                seen.contains(&NetworkMessage::Ping)
            },
            || {},
        );
        assert!(got_ping);
        assert!(
            !seen
                .iter()
                .any(|m| matches!(m, NetworkMessage::Consensus(_))),
            "consensus message from a non-allowed sender reached the application"
        );
    }

    /// The allowlist follows the validator set: a sender that was dropped
    /// starts getting through once it is added, without a restart.
    #[test]
    fn a_sender_added_later_is_heard() {
        use qubit_consensus::message::ConsensusMessage;
        use qubit_core::consensus_vote::{SignedVote, Vote, VoteType};

        let _guard = gossip_test_guard();
        let addr_a = ephemeral_addr();
        let addr_b = ephemeral_addr();
        let node_a = GossipNode::bind_with_consensus_senders(
            GossipIdentity::from_validator(0),
            addr_a,
            vec![PeerInfo::new(PeerId::from_validator(1), addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            Some(Vec::new()),
        )
        .unwrap();
        let node_b = GossipNode::bind(
            GossipIdentity::from_validator(1),
            addr_b,
            vec![PeerInfo::new(PeerId::from_validator(0), addr_a)],
            DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();
        wait_for_peers_pair(0, 1, &node_a, &node_b, Duration::from_secs(10));

        let vote = NetworkMessage::Consensus(ConsensusMessage::Vote(SignedVote {
            vote: Vote {
                vote_type: VoteType::Prevote,
                height: 1,
                round: 0,
                block_hash: [0u8; 32],
                validator: 1,
            },
            signature: [0u8; qubit_crypto::DSA_SIG_LEN],
        }));

        // Not allowed yet: the vote is dropped (the ping behind it shows it
        // was handled).
        node_b.broadcast(&vote);
        node_b.broadcast(&NetworkMessage::Ping);
        let mut seen = Vec::new();
        assert!(wait_for_message(
            "Ping arrives",
            Duration::from_secs(10),
            || {
                seen.extend(drain_inbox(&node_a, "a"));
                seen.contains(&NetworkMessage::Ping)
            },
            || {},
        ));
        assert!(!seen
            .iter()
            .any(|m| matches!(m, NetworkMessage::Consensus(_))));

        // Allowed now.
        node_a.set_consensus_senders(vec![PeerId::from_validator(1).node_id()]);
        node_b.broadcast(&vote);
        let mut heard = Vec::new();
        assert!(wait_for_message(
            "vote arrives after the sender was added",
            Duration::from_secs(10),
            || {
                heard.extend(drain_inbox(&node_a, "a"));
                heard
                    .iter()
                    .any(|m| matches!(m, NetworkMessage::Consensus(_)))
            },
            || {},
        ));
    }

    #[test]
    fn plaintext_frame_is_rejected() {
        let _guard = gossip_test_guard();

        let addr_b = ephemeral_addr();
        let addr_a = ephemeral_addr();
        eprintln!("plaintext rejection test: v0@{addr_a} v1@{addr_b}");
        let node_a = GossipNode::bind(
            GossipIdentity::from_validator(0),
            addr_a,
            vec![PeerInfo::new(PeerId::from_validator(1), addr_b)],
            DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();
        let node_b = GossipNode::bind(
            GossipIdentity::from_validator(1),
            addr_b,
            vec![PeerInfo::new(PeerId::from_validator(0), addr_a)],
            DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();

        wait_for_peers_pair(0, 1, &node_a, &node_b, Duration::from_secs(10));
        let peers_before = node_a.connected_peer_count();
        eprintln!("sending legacy plaintext Ping to v1@{addr_b}");
        let mut stream = TcpStream::connect(addr_b).unwrap();
        let plain = encode_frame(&NetworkMessage::Ping);
        stream.write_all(&plain).unwrap();
        stream.flush().unwrap();

        thread::sleep(Duration::from_millis(500));
        let peers_after = node_a.connected_peer_count();
        eprintln!(
            "after plaintext inject: v0 peers {peers_before} -> {peers_after} ids={:?}",
            node_a.connected_peer_ids()
        );
        assert!(
            peers_after >= 1,
            "encrypted gossip session should survive plaintext rejection"
        );
        let _ = node_b;
    }

    #[test]
    fn wire_bytes_are_not_plaintext_codec() {
        let alice = GossipIdentity::from_validator(0);
        let bob = GossipIdentity::from_validator(1);
        let bob_id = bob.node_id();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut session = accept(&mut stream, bob.node()).unwrap();
            let frame = read_raw_frame(&mut stream).unwrap();
            assert_eq!(frame[0], 0x01); // WIRE_ENCRYPTED
            let plain = session.decrypt_payload(&frame).unwrap();
            let (msg, _) = decode_frame(&plain).unwrap();
            assert_eq!(msg, NetworkMessage::Ping);
            session
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let mut session = dial(&mut stream, alice.node(), &bob_id).unwrap();
        let wire = session
            .encrypt_frame(&encode_frame(&NetworkMessage::Ping))
            .unwrap();
        stream.write_all(&wire).unwrap();
        stream.flush().unwrap();
        server.join().unwrap();
    }

    fn read_raw_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        read_exact(stream, &mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        read_exact(stream, &mut body)?;
        Ok(body)
    }
}

#[cfg(test)]
mod discovery_tests;
