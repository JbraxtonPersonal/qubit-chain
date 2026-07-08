//! Fan-out broadcast to all connected peers, pruning connections that fail to
//! send. Writes run concurrently (one thread per peer) so a slow peer cannot
//! stall delivery to the others within the write timeout.

use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;

use crate::session::EncryptedSession;
use crate::NetworkMessage;

use super::connection::{write_encrypted_frame, PeerConnection, GOSSIP_WRITE_TIMEOUT};

pub(crate) fn broadcast_to_peers(
    peers_store: &Arc<Mutex<Vec<PeerConnection>>>,
    msg: &NetworkMessage,
) {
    // Snapshot cloned streams + session handles so the peers lock is not held
    // across blocking writes.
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

    // Remove failed connections by descending index so earlier indices stay valid.
    failed.sort_unstable();
    let mut guard = peers_store.lock().unwrap();
    for i in failed.into_iter().rev() {
        if i < guard.len() {
            let peer_id = guard[i].peer_validator_id();
            guard.remove(i);
            tracing::info!(peer = ?peer_id, "gossip peer disconnected (send failed)");
        }
    }
}
