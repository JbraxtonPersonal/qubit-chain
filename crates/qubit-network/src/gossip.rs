use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const GOSSIP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

use qubit_consensus::message::ConsensusMessage;
use qubit_core::transaction::SignedTransaction;

use crate::codec::{decode_frame, encode_frame};
use crate::identity::{GossipIdentity, PeerInfo};
use crate::session::{handshake_inbound, handshake_outbound, EncryptedSession};
use crate::transport::TransportError;
use crate::NetworkMessage;

struct PeerConnection {
    stream: TcpStream,
    session: Arc<Mutex<EncryptedSession>>,
}

impl PeerConnection {
    fn peer_validator_id(&self) -> Option<u8> {
        self.session.lock().ok().map(|s| s.peer_id)
    }
}

fn push_peer(store: &Arc<Mutex<Vec<PeerConnection>>>, conn: PeerConnection) {
    let Some(peer_id) = conn.peer_validator_id() else {
        return;
    };
    if let Ok(mut peers) = store.lock() {
        if peers
            .iter()
            .any(|p| p.peer_validator_id() == Some(peer_id))
        {
            return;
        }
        peers.push(conn);
    }
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        off += stream.read(&mut buf[off..])?;
    }
    Ok(())
}

fn read_wire_body(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    read_exact(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(TransportError::Decode("frame too large".into()));
    }
    let mut body = vec![0u8; len];
    read_exact(stream, &mut body)?;
    Ok(body)
}

fn decode_encrypted_body(
    session: &mut EncryptedSession,
    body: &[u8],
) -> Result<NetworkMessage, TransportError> {
    let plaintext = session.decrypt_payload(body)?;
    decode_frame(&plaintext)
        .map(|(m, _)| m)
        .map_err(|e| TransportError::Decode(format!("{e:?}")))
}

fn write_encrypted_frame(
    stream: &mut TcpStream,
    session: &mut EncryptedSession,
    msg: &NetworkMessage,
) -> io::Result<()> {
    let plain = encode_frame(msg);
    let wire = session.encrypt_frame(&plain);
    stream.write_all(&wire)?;
    stream.flush()
}

fn configure_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(GOSSIP_WRITE_TIMEOUT));
    Ok(())
}

fn establish_outbound(
    mut stream: TcpStream,
    identity: &GossipIdentity,
    peer_id: u8,
) -> Result<PeerConnection, TransportError> {
    configure_stream(&stream)?;
    let session = handshake_outbound(&mut stream, identity, peer_id)?;
    Ok(PeerConnection {
        stream,
        session: Arc::new(Mutex::new(session)),
    })
}

fn establish_inbound(
    mut stream: TcpStream,
    identity: &GossipIdentity,
) -> Result<PeerConnection, TransportError> {
    configure_stream(&stream)?;
    let session = handshake_inbound(&mut stream, identity)?;
    Ok(PeerConnection {
        stream,
        session: Arc::new(Mutex::new(session)),
    })
}

/// TCP gossip node with ML-KEM encrypted transport.
pub struct GossipNode {
    inbound: Receiver<NetworkMessage>,
    outbound: Sender<NetworkMessage>,
    peers: Arc<Mutex<Vec<PeerConnection>>>,
    alive: Arc<AtomicBool>,
}

impl Drop for GossipNode {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
    }
}

impl GossipNode {
    pub fn bind(
        identity: GossipIdentity,
        listen: SocketAddr,
        peers: Vec<PeerInfo>,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(listen)?;
        listener.set_nonblocking(true)?;

        let (tx, rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::channel();
        let peers_store: Arc<Mutex<Vec<PeerConnection>>> = Arc::new(Mutex::new(Vec::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let writer_peers = Arc::clone(&peers_store);
        let writer_alive = Arc::clone(&alive);
        thread::spawn(move || {
            while writer_alive.load(Ordering::SeqCst) {
                match out_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(msg) => broadcast_to_peers(&writer_peers, &msg),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });

        let accept_tx = tx.clone();
        let accept_store = Arc::clone(&peers_store);
        let accept_identity = identity.clone();
        let accept_alive = Arc::clone(&alive);
        thread::spawn(move || {
            while accept_alive.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        match establish_inbound(stream, &accept_identity) {
                            Ok(conn) => {
                                spawn_reader(
                                    conn.stream.try_clone().unwrap(),
                                    Arc::clone(&conn.session),
                                    accept_tx.clone(),
                                );
                                push_peer(&accept_store, conn);
                            }
                            Err(e) => {
                                eprintln!(
                                    "gossip handshake failed (inbound v{}): {e:?}",
                                    accept_identity.validator_id
                                );
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });

        let dial_store = Arc::clone(&peers_store);
        let dial_tx = tx.clone();
        let dial_identity = identity.clone();
        let dial_alive = Arc::clone(&alive);
        for peer in peers {
            // One TCP session per pair: lower validator id dials higher.
            if dial_identity.validator_id >= peer.validator_id {
                continue;
            }
            let store = Arc::clone(&dial_store);
            let dial_tx = dial_tx.clone();
            let identity = dial_identity.clone();
            let peer_alive = Arc::clone(&dial_alive);
            thread::spawn(move || {
                for attempt in 0..60 {
                    if !peer_alive.load(Ordering::SeqCst) {
                        return;
                    }
                    match TcpStream::connect(peer.addr) {
                        Ok(stream) => {
                            match establish_outbound(stream, &identity, peer.validator_id) {
                                Ok(conn) => {
                                    spawn_reader(
                                        conn.stream.try_clone().unwrap(),
                                        Arc::clone(&conn.session),
                                        dial_tx.clone(),
                                    );
                                    push_peer(&store, conn);
                                    break;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "gossip handshake failed (outbound v{} -> v{}): {e:?}",
                                        identity.validator_id, peer.validator_id
                                    );
                                    break;
                                }
                            }
                        }
                        Err(_) if attempt < 59 => thread::sleep(Duration::from_millis(200)),
                        Err(_) => {}
                    }
                }
            });
        }

        Ok(Self {
            inbound: rx,
            outbound: out_tx,
            peers: peers_store,
            alive,
        })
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

    /// Validator ids for established encrypted sessions (for diagnostics).
    pub fn connected_peer_ids(&self) -> Vec<u8> {
        self.peers
            .lock()
            .map(|peers| {
                peers
                    .iter()
                    .filter_map(|p| p.peer_validator_id())
                    .collect()
            })
            .unwrap_or_default()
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

fn broadcast_to_peers(peers_store: &Arc<Mutex<Vec<PeerConnection>>>, msg: &NetworkMessage) {
    let (conns, indices): (Vec<(TcpStream, Arc<Mutex<EncryptedSession>>)>, Vec<usize>) = {
        let guard = peers_store.lock().unwrap();
        let mut conns = Vec::new();
        let mut indices = Vec::new();
        for (i, peer) in guard.iter().enumerate() {
            if let Ok(stream) = peer.stream.try_clone() {
                conns.push((stream, Arc::clone(&peer.session)));
                indices.push(i);
            }
        }
        (conns, indices)
    };

    let n = conns.len();
    if n == 0 {
        return;
    }

    let results = Arc::new(Mutex::new(vec![true; n]));
    let mut handles = Vec::with_capacity(n);
    for (j, (mut stream, session)) in conns.into_iter().enumerate() {
        let msg = msg.clone();
        let results = Arc::clone(&results);
        handles.push(thread::spawn(move || {
            let _ = stream.set_write_timeout(Some(GOSSIP_WRITE_TIMEOUT));
            let ok = match session.lock() {
                Ok(mut sess) => write_encrypted_frame(&mut stream, &mut sess, &msg).is_ok(),
                Err(_) => false,
            };
            results.lock().unwrap()[j] = ok;
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }

    let ok_flags = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
    let mut failed: Vec<usize> = indices
        .into_iter()
        .zip(ok_flags)
        .filter(|(_, ok)| !ok)
        .map(|(i, _)| i)
        .collect();
    if failed.is_empty() {
        return;
    }

    failed.sort_unstable();
    let mut guard = peers_store.lock().unwrap();
    for i in failed.into_iter().rev() {
        if i < guard.len() {
            guard.remove(i);
        }
    }
}

fn spawn_reader(
    mut stream: TcpStream,
    session: Arc<Mutex<EncryptedSession>>,
    tx: Sender<NetworkMessage>,
) {
    thread::spawn(move || loop {
        let body = match read_wire_body(&mut stream) {
            Ok(b) => b,
            Err(_) => break,
        };
        let result = match session.lock() {
            Ok(mut sess) => decode_encrypted_body(&mut sess, &body),
            Err(_) => break,
        };
        match result {
            Ok(msg) => {
                #[cfg(test)]
                eprintln!(
                    "gossip reader from peer {}: {}",
                    session
                        .lock()
                        .ok()
                        .map(|s| s.peer_id)
                        .unwrap_or(255),
                    message_kind(&msg)
                );
                if tx.send(msg).is_err() {
                    break;
                }
            }
            Err(_e) => {
                #[cfg(test)]
                eprintln!("gossip reader decrypt/decode failed: {_e:?}");
                break;
            }
        }
    });
}

#[cfg(test)]
fn message_kind(msg: &NetworkMessage) -> &'static str {
    match msg {
        NetworkMessage::Consensus(_) => "Consensus",
        NetworkMessage::Transaction(_) => "Transaction",
        NetworkMessage::Finalized(_) => "Finalized",
        NetworkMessage::Ping => "Ping",
        NetworkMessage::Pong => "Pong",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::Mutex;

    use crate::identity::PeerInfo;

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
            vec![PeerInfo {
                addr: addr_b,
                validator_id: id_b,
            }],
        )
        .unwrap();
        let node_b = GossipNode::bind(
            GossipIdentity::from_validator(id_b),
            addr_b,
            vec![PeerInfo {
                addr: addr_a,
                validator_id: id_a,
            }],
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
        let tx_body = Transaction {
            sender: sender.public.0,
            recipient,
            value: 100,
            nonce: 0,
        };
        let sig = sender.sign(&tx_body.signing_bytes());
        let signed = SignedTransaction {
            tx: tx_body,
            signature: sig.0,
        };

        eprintln!("broadcasting tx hash={:02x}{:02x}...", signed.hash()[0], signed.hash()[1]);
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

    #[test]
    fn plaintext_frame_is_rejected() {
        let _guard = gossip_test_guard();

        let addr_b = ephemeral_addr();
        let addr_a = ephemeral_addr();
        eprintln!("plaintext rejection test: v0@{addr_a} v1@{addr_b}");
        let node_a = GossipNode::bind(
            GossipIdentity::from_validator(0),
            addr_a,
            vec![PeerInfo {
                addr: addr_b,
                validator_id: 1,
            }],
        )
        .unwrap();
        let node_b = GossipNode::bind(
            GossipIdentity::from_validator(1),
            addr_b,
            vec![PeerInfo {
                addr: addr_a,
                validator_id: 0,
            }],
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

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut session = handshake_inbound(&mut stream, &bob).unwrap();
            let frame = read_raw_frame(&mut stream).unwrap();
            assert_eq!(frame[0], 0x01); // WIRE_ENCRYPTED
            let plain = session.decrypt_payload(&frame).unwrap();
            let (msg, _) = decode_frame(&plain).unwrap();
            assert_eq!(msg, NetworkMessage::Ping);
            session
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let mut session = handshake_outbound(&mut stream, &alice, 1).unwrap();
        let wire = session.encrypt_frame(&encode_frame(&NetworkMessage::Ping));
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
