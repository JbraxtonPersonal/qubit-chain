use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use qubit_consensus::message::ConsensusMessage;
use qubit_core::transaction::SignedTransaction;

use crate::codec::{decode_frame, encode_frame};
use crate::transport::TransportError;
use crate::NetworkMessage;

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        off += stream.read(&mut buf[off..])?;
    }
    Ok(())
}

fn read_frame(stream: &mut TcpStream) -> Result<NetworkMessage, TransportError> {
    let mut len_buf = [0u8; 4];
    read_exact(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(TransportError::Decode("frame too large".into()));
    }
    let mut payload = vec![0u8; len];
    read_exact(stream, &mut payload)?;
    decode_frame(&[len_buf.as_slice(), payload.as_slice()].concat())
        .map(|(m, _)| m)
        .map_err(|e| TransportError::Decode(format!("{e:?}")))
}

fn write_frame(stream: &mut TcpStream, msg: &NetworkMessage) -> io::Result<()> {
    let frame = encode_frame(msg);
    stream.write_all(&frame)?;
    stream.flush()
}

/// TCP gossip node: accepts inbound connections and dials peers.
pub struct GossipNode {
    inbound: Receiver<NetworkMessage>,
    outbound: Sender<NetworkMessage>,
    peers: Arc<Mutex<Vec<TcpStream>>>,
}

impl GossipNode {
    pub fn bind(listen: SocketAddr, peers: Vec<SocketAddr>) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(listen)?;
        listener.set_nonblocking(true)?;

        let (tx, rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::channel();
        let peers_store: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));

        let writer_peers = Arc::clone(&peers_store);
        thread::spawn(move || {
            while let Ok(msg) = out_rx.recv() {
                if let Ok(mut peers) = writer_peers.lock() {
                    peers.retain_mut(|stream| write_frame(stream, &msg).is_ok());
                }
            }
        });

        // Accept loop
        let accept_tx = tx.clone();
        let accept_store = Arc::clone(&peers_store);
        thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        spawn_reader(stream.try_clone().unwrap(), accept_tx.clone());
                        if let Ok(mut store) = accept_store.lock() {
                            store.push(stream);
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });

        // Dial peers
        let dial_store = Arc::clone(&peers_store);
        let dial_tx = tx.clone();
        for peer in peers {
            let store = Arc::clone(&dial_store);
            let dial_tx = dial_tx.clone();
            thread::spawn(move || {
                for attempt in 0..60 {
                    match TcpStream::connect(peer) {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            spawn_reader(stream.try_clone().unwrap(), dial_tx.clone());
                            if let Ok(mut s) = store.lock() {
                                s.push(stream);
                            }
                            break;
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

    pub fn wait_for_peers(&self, min: usize, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if self.connected_peer_count() >= min {
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    pub fn try_recv(&self) -> Option<NetworkMessage> {
        self.inbound.try_recv().ok()
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<NetworkMessage> {
        self.inbound.recv_timeout(timeout).ok()
    }
}

fn spawn_reader(mut stream: TcpStream, tx: Sender<NetworkMessage>) {
    thread::spawn(move || loop {
        match read_frame(&mut stream) {
            Ok(msg) => {
                if tx.send(msg).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn local_gossip_transaction() {
        use qubit_core::account::Address;
        use qubit_core::dev_keypair;
        use qubit_core::transaction::{SignedTransaction, Transaction};

        let port_a = 19200;
        let port_b = 19201;
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);

        let node_a = GossipNode::bind(addr_a, vec![addr_b]).unwrap();
        let node_b = GossipNode::bind(addr_b, vec![addr_a]).unwrap();

        thread::sleep(Duration::from_millis(500));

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

        node_a.broadcast_transaction(&signed);

        let mut got = false;
        for _ in 0..40 {
            if let Some(NetworkMessage::Transaction(rx)) = node_b.try_recv() {
                assert_eq!(rx.hash(), signed.hash());
                got = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(got, "transaction gossip did not deliver within 4s");
    }

    #[test]
    fn local_gossip_ping_pong() {
        let port_a = 19100;
        let port_b = 19101;
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);

        let node_a = GossipNode::bind(addr_a, vec![addr_b]).unwrap();
        let node_b = GossipNode::bind(addr_b, vec![addr_a]).unwrap();

        thread::sleep(Duration::from_millis(500));
        node_a.broadcast(&NetworkMessage::Ping);

        let mut got_pong = false;
        for _ in 0..20 {
            if let Some(NetworkMessage::Ping) = node_b.try_recv() {
                node_b.broadcast(&NetworkMessage::Pong);
            }
            if let Some(NetworkMessage::Pong) = node_a.recv_timeout(Duration::from_millis(200)) {
                got_pong = true;
                break;
            }
        }
        assert!(got_pong);
    }
}
