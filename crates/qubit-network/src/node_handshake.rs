//! Handshake v2: authenticates a node by its own key, not a validator index.
//!
//! Differences from the v1 handshake in `session`:
//! - Peers are identified by `NodeId` (hash of their ML-DSA key), so any node
//!   can connect. The dialer pins the id it expects; the listener accepts any
//!   valid key and lets the caller decide whether that node is allowed.
//! - Each side contributes a fresh random nonce, and every signature covers the
//!   whole transcript so far. A recorded handshake cannot be replayed, because
//!   the listener's nonce is different next time.
//! - The listener uses a throwaway ML-KEM key per connection. Stealing a node's
//!   long-term key later does not reveal past sessions (forward secrecy).
//!
//! Message flow (all inside handshake frames):
//!
//! ```text
//! dialer                                     listener
//!   | -- HELLO  dsa_pk, nonce_d ------------> |
//!   | <- OFFER  dsa_pk, eph_kem_pk, nonce_l,  |
//!   |           sig(hello, offer body)        |
//!   | -- INIT   kem_ct, sig(transcript, ct) ->|
//!   | <- ACK    sig(transcript, init) ------- |
//! ```

use std::io;
use std::net::TcpStream;
use std::time::Duration;

use qubit_crypto::{
    hash256, random_bytes, DsaPublicKey, DsaSignature, Hash256, KemCiphertext, KemKeypair,
    KemPublicKey, Role, SessionCipher, DSA_PUBKEY_LEN, DSA_SIG_LEN, KEM_CT_LEN, KEM_PUBKEY_LEN,
};

use crate::node_identity::{NodeId, NodeIdentity};
use crate::session::{
    decrypt_payload_with, encrypt_frame_with, read_handshake_frame, write_handshake_frame,
};
use crate::transport::TransportError;

const DOMAIN_OFFER: &[u8] = b"qubit-node-handshake/v2/offer";
const DOMAIN_INIT: &[u8] = b"qubit-node-handshake/v2/init";
const DOMAIN_ACK: &[u8] = b"qubit-node-handshake/v2/ack";
const DOMAIN_KEY: &[u8] = b"qubit-node-handshake/v2/session-key";

const MSG_HELLO: u8 = 0x11;
const MSG_OFFER: u8 = 0x12;
const MSG_INIT: u8 = 0x13;
const MSG_ACK: u8 = 0x14;

const NONCE_LEN: usize = 32;

const HELLO_LEN: usize = 1 + DSA_PUBKEY_LEN + NONCE_LEN;
const OFFER_BODY_LEN: usize = 1 + DSA_PUBKEY_LEN + KEM_PUBKEY_LEN + NONCE_LEN;
const OFFER_LEN: usize = OFFER_BODY_LEN + DSA_SIG_LEN;
const INIT_LEN: usize = 1 + KEM_CT_LEN + DSA_SIG_LEN;
const ACK_LEN: usize = 1 + DSA_SIG_LEN;

/// Upper bound for the whole handshake. Without it a peer that connects and
/// goes silent holds a thread and a socket forever, which on an open network
/// is a cheap way to exhaust a node.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// An authenticated, encrypted channel to a peer known by its `NodeId`.
pub struct NodeSession {
    cipher: SessionCipher,
    peer: NodeId,
    peer_key: DsaPublicKey,
}

impl NodeSession {
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    pub fn peer_key(&self) -> &DsaPublicKey {
        &self.peer_key
    }

    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        encrypt_frame_with(&mut self.cipher, plaintext)
    }

    pub fn decrypt_payload(&mut self, wire_body: &[u8]) -> Result<Vec<u8>, TransportError> {
        decrypt_payload_with(&mut self.cipher, wire_body)
    }
}

fn err(msg: &str) -> TransportError {
    TransportError::Handshake(msg.to_string())
}

// ---------------------------------------------------------------------------
// Pure message steps. They work on bytes only, so tests can tamper with any
// message without a socket in between.
// ---------------------------------------------------------------------------

struct DialerAfterHello {
    hello: Vec<u8>,
}

fn dialer_hello(local: &NodeIdentity) -> (DialerAfterHello, Vec<u8>) {
    let mut hello = Vec::with_capacity(HELLO_LEN);
    hello.push(MSG_HELLO);
    hello.extend_from_slice(&local.public_key().0);
    hello.extend_from_slice(&random_bytes::<NONCE_LEN>());
    (
        DialerAfterHello {
            hello: hello.clone(),
        },
        hello,
    )
}

struct ListenerAfterOffer {
    ephemeral: KemKeypair,
    hello: Vec<u8>,
    offer: Vec<u8>,
    dialer_key: DsaPublicKey,
}

fn listener_offer(
    local: &NodeIdentity,
    hello: &[u8],
) -> Result<(ListenerAfterOffer, Vec<u8>), TransportError> {
    if hello.len() != HELLO_LEN || hello[0] != MSG_HELLO {
        return Err(err("malformed hello"));
    }
    let dialer_key = read_dsa_key(&hello[1..1 + DSA_PUBKEY_LEN]);
    if NodeId::from_public_key(&dialer_key) == local.node_id() {
        return Err(err("self connection"));
    }

    let ephemeral = KemKeypair::generate();
    let mut offer = Vec::with_capacity(OFFER_LEN);
    offer.push(MSG_OFFER);
    offer.extend_from_slice(&local.public_key().0);
    offer.extend_from_slice(&ephemeral.public.0);
    offer.extend_from_slice(&random_bytes::<NONCE_LEN>());

    let sig = local.sign(&offer_signing_bytes(hello, &offer));
    offer.extend_from_slice(&sig.0);

    Ok((
        ListenerAfterOffer {
            ephemeral,
            hello: hello.to_vec(),
            offer: offer.clone(),
            dialer_key,
        },
        offer,
    ))
}

struct DialerAfterInit {
    transcript_after_init: Hash256,
    shared: [u8; 32],
    listener_key: DsaPublicKey,
}

fn dialer_init(
    local: &NodeIdentity,
    expected: &NodeId,
    state: &DialerAfterHello,
    offer: &[u8],
) -> Result<(DialerAfterInit, Vec<u8>), TransportError> {
    if offer.len() != OFFER_LEN || offer[0] != MSG_OFFER {
        return Err(err("malformed offer"));
    }
    let listener_key = read_dsa_key(&offer[1..1 + DSA_PUBKEY_LEN]);

    // Pin first: until the key matches the id the user asked for, nothing the
    // listener sent is worth the cost of verifying a signature.
    if &NodeId::from_public_key(&listener_key) != expected {
        return Err(err("peer key does not match expected node id"));
    }
    if &local.node_id() == expected {
        return Err(err("self connection"));
    }

    let (body, sig_bytes) = offer.split_at(OFFER_BODY_LEN);
    let sig = read_signature(sig_bytes);
    if !listener_key.verify(&offer_signing_bytes(&state.hello, body), &sig) {
        return Err(err("offer signature invalid"));
    }

    let kem_start = 1 + DSA_PUBKEY_LEN;
    let mut kem_bytes = [0u8; KEM_PUBKEY_LEN];
    kem_bytes.copy_from_slice(&offer[kem_start..kem_start + KEM_PUBKEY_LEN]);
    let (ct, shared) = KemPublicKey(kem_bytes)
        .try_encapsulate()
        .map_err(|_| err("peer sent an invalid KEM key"))?;

    let transcript = transcript_hash(&state.hello, offer);
    let dialer_sig = local.sign(&init_signing_bytes(&transcript, &ct));

    let mut init = Vec::with_capacity(INIT_LEN);
    init.push(MSG_INIT);
    init.extend_from_slice(&ct.0);
    init.extend_from_slice(&dialer_sig.0);

    Ok((
        DialerAfterInit {
            transcript_after_init: next_transcript(&transcript, &init),
            shared,
            listener_key,
        },
        init,
    ))
}

fn listener_ack(
    local: &NodeIdentity,
    state: ListenerAfterOffer,
    init: &[u8],
) -> Result<(NodeSession, Vec<u8>), TransportError> {
    if init.len() != INIT_LEN || init[0] != MSG_INIT {
        return Err(err("malformed init"));
    }
    let mut ct_bytes = [0u8; KEM_CT_LEN];
    ct_bytes.copy_from_slice(&init[1..1 + KEM_CT_LEN]);
    let ct = KemCiphertext(ct_bytes);
    let sig = read_signature(&init[1 + KEM_CT_LEN..]);

    let transcript = transcript_hash(&state.hello, &state.offer);
    if !state
        .dialer_key
        .verify(&init_signing_bytes(&transcript, &ct), &sig)
    {
        return Err(err("init signature invalid"));
    }

    let shared = state.ephemeral.decapsulate(&ct);
    let after_init = next_transcript(&transcript, init);

    let ack_sig = local.sign(&ack_signing_bytes(&after_init));
    let mut ack = Vec::with_capacity(ACK_LEN);
    ack.push(MSG_ACK);
    ack.extend_from_slice(&ack_sig.0);

    let session = NodeSession {
        cipher: SessionCipher::new(derive_master(&shared, &after_init), Role::Listener),
        peer: NodeId::from_public_key(&state.dialer_key),
        peer_key: state.dialer_key,
    };
    Ok((session, ack))
}

fn dialer_finish(state: DialerAfterInit, ack: &[u8]) -> Result<NodeSession, TransportError> {
    if ack.len() != ACK_LEN || ack[0] != MSG_ACK {
        return Err(err("malformed ack"));
    }
    let sig = read_signature(&ack[1..]);
    if !state
        .listener_key
        .verify(&ack_signing_bytes(&state.transcript_after_init), &sig)
    {
        return Err(err("ack signature invalid"));
    }
    Ok(NodeSession {
        cipher: SessionCipher::new(
            derive_master(&state.shared, &state.transcript_after_init),
            Role::Dialer,
        ),
        peer: NodeId::from_public_key(&state.listener_key),
        peer_key: state.listener_key,
    })
}

// ---------------------------------------------------------------------------
// TCP wrappers
// ---------------------------------------------------------------------------

/// Dial a peer and prove we hold `local`'s key; fail unless the peer holds the
/// key behind `expected`.
pub fn dial(
    stream: &mut TcpStream,
    local: &NodeIdentity,
    expected: &NodeId,
) -> Result<NodeSession, TransportError> {
    with_handshake_timeout(stream, |stream| {
        let (state, hello) = dialer_hello(local);
        write_handshake_frame(stream, &hello)?;
        let offer = read_handshake_frame(stream)?;
        let (state, init) = dialer_init(local, expected, &state, &offer)?;
        write_handshake_frame(stream, &init)?;
        let ack = read_handshake_frame(stream)?;
        dialer_finish(state, &ack)
    })
}

/// Accept a peer. Any node with a valid key passes; the caller checks
/// `NodeSession::peer` against whatever admission rule applies.
pub fn accept(stream: &mut TcpStream, local: &NodeIdentity) -> Result<NodeSession, TransportError> {
    with_handshake_timeout(stream, |stream| {
        let hello = read_handshake_frame(stream)?;
        let (state, offer) = listener_offer(local, &hello)?;
        write_handshake_frame(stream, &offer)?;
        let init = read_handshake_frame(stream)?;
        let (session, ack) = listener_ack(local, state, &init)?;
        write_handshake_frame(stream, &ack)?;
        Ok(session)
    })
}

/// Run `f` with read and write timeouts, then put the stream's previous
/// timeouts back so normal gossip traffic is not affected.
fn with_handshake_timeout<T>(
    stream: &mut TcpStream,
    f: impl FnOnce(&mut TcpStream) -> Result<T, TransportError>,
) -> Result<T, TransportError> {
    let prev_read = stream.read_timeout()?;
    let prev_write = stream.write_timeout()?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;

    let result = f(stream);

    // Restore even when the handshake failed; a failed restore on a stream we
    // are about to drop is not worth masking the real error.
    let restored: io::Result<()> = stream
        .set_read_timeout(prev_read)
        .and_then(|_| stream.set_write_timeout(prev_write));
    match (result, restored) {
        (Ok(v), Ok(())) => Ok(v),
        (Ok(_), Err(e)) => Err(e.into()),
        (Err(e), _) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Transcript helpers
// ---------------------------------------------------------------------------

fn read_dsa_key(bytes: &[u8]) -> DsaPublicKey {
    let mut out = [0u8; DSA_PUBKEY_LEN];
    out.copy_from_slice(bytes);
    DsaPublicKey::from_bytes(out)
}

fn read_signature(bytes: &[u8]) -> DsaSignature {
    let mut out = [0u8; DSA_SIG_LEN];
    out.copy_from_slice(bytes);
    DsaSignature(out)
}

fn offer_signing_bytes(hello: &[u8], offer_body: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(DOMAIN_OFFER.len() + hello.len() + OFFER_BODY_LEN);
    t.extend_from_slice(DOMAIN_OFFER);
    t.extend_from_slice(hello);
    t.extend_from_slice(&offer_body[..OFFER_BODY_LEN]);
    t
}

fn transcript_hash(hello: &[u8], offer: &[u8]) -> Hash256 {
    let mut t = Vec::with_capacity(hello.len() + offer.len());
    t.extend_from_slice(hello);
    t.extend_from_slice(offer);
    hash256(&t)
}

fn next_transcript(prev: &Hash256, message: &[u8]) -> Hash256 {
    let mut t = Vec::with_capacity(prev.len() + message.len());
    t.extend_from_slice(prev);
    t.extend_from_slice(message);
    hash256(&t)
}

fn init_signing_bytes(transcript: &Hash256, ct: &KemCiphertext) -> Vec<u8> {
    let mut t = Vec::with_capacity(DOMAIN_INIT.len() + transcript.len() + KEM_CT_LEN);
    t.extend_from_slice(DOMAIN_INIT);
    t.extend_from_slice(transcript);
    t.extend_from_slice(&ct.0);
    t
}

fn ack_signing_bytes(transcript: &Hash256) -> Vec<u8> {
    let mut t = Vec::with_capacity(DOMAIN_ACK.len() + transcript.len());
    t.extend_from_slice(DOMAIN_ACK);
    t.extend_from_slice(transcript);
    t
}

/// Session key = hash of the KEM secret and the full transcript, so the key is
/// tied to this exact exchange and cannot be reproduced by splicing messages
/// from two different handshakes.
fn derive_master(shared: &[u8; 32], transcript: &Hash256) -> [u8; 32] {
    let mut input = Vec::with_capacity(DOMAIN_KEY.len() + 32 + 32);
    input.extend_from_slice(DOMAIN_KEY);
    input.extend_from_slice(shared);
    input.extend_from_slice(transcript);
    hash256(&input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    use crate::codec::{decode_frame, encode_frame};
    use crate::NetworkMessage;

    fn pipe_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (server, _) = listener.accept().unwrap();
        (client.join().unwrap(), server)
    }

    /// Run all four steps in memory and hand back every message, so a test can
    /// change one and see where the handshake stops.
    struct Transcript {
        hello: Vec<u8>,
        init: Vec<u8>,
    }

    fn run_in_memory(dialer: &NodeIdentity, listener: &NodeIdentity) -> Transcript {
        let (d1, hello) = dialer_hello(dialer);
        let (_l1, offer) = listener_offer(listener, &hello).unwrap();
        let (_d2, init) = dialer_init(dialer, &listener.node_id(), &d1, &offer).unwrap();
        Transcript { hello, init }
    }

    #[test]
    fn handshake_roundtrip_over_tcp() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let bob_id = bob.node_id();
        let alice_id = alice.node_id();
        let (mut c, mut s) = pipe_pair();

        let server = thread::spawn(move || accept(&mut s, &bob).unwrap());
        let client = dial(&mut c, &alice, &bob_id).unwrap();
        let server = server.join().unwrap();

        assert_eq!(client.peer(), bob_id);
        assert_eq!(server.peer(), alice_id);
    }

    #[test]
    fn encrypted_traffic_flows_both_ways() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let bob_id = bob.node_id();
        let (mut c, mut s) = pipe_pair();

        let server = thread::spawn(move || accept(&mut s, &bob).unwrap());
        let mut client = dial(&mut c, &alice, &bob_id).unwrap();
        let mut server = server.join().unwrap();

        let plain = encode_frame(&NetworkMessage::Ping);
        let wire = client.encrypt_frame(&plain).unwrap();
        let got = server.decrypt_payload(&wire[4..]).unwrap();
        assert_eq!(decode_frame(&got).unwrap().0, NetworkMessage::Ping);

        let wire = server.encrypt_frame(&plain).unwrap();
        let got = client.decrypt_payload(&wire[4..]).unwrap();
        assert_eq!(decode_frame(&got).unwrap().0, NetworkMessage::Ping);
    }

    #[test]
    fn dialer_rejects_peer_with_wrong_node_id() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let impostor = NodeIdentity::generate();
        let (_d, hello) = dialer_hello(&alice);
        let (_l, offer) = listener_offer(&impostor, &hello).unwrap();
        let (d, _) = dialer_hello(&alice);
        // The dialer wanted bob but the listener presented the impostor's key.
        let res = dialer_init(&alice, &bob.node_id(), &d, &offer);
        assert!(res.is_err());
    }

    #[test]
    fn dialer_rejects_tampered_offer_signature() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let (d, hello) = dialer_hello(&alice);
        let (_l, mut offer) = listener_offer(&bob, &hello).unwrap();
        let last = offer.len() - 1;
        offer[last] ^= 0x01;
        assert!(dialer_init(&alice, &bob.node_id(), &d, &offer).is_err());
    }

    #[test]
    fn dialer_rejects_swapped_ephemeral_key() {
        // A man in the middle replaces the listener's ephemeral KEM key with its
        // own. The offer signature covers that key, so this must fail.
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let (d, hello) = dialer_hello(&alice);
        let (_l, mut offer) = listener_offer(&bob, &hello).unwrap();
        let mitm_kem = KemKeypair::generate();
        let start = 1 + DSA_PUBKEY_LEN;
        offer[start..start + KEM_PUBKEY_LEN].copy_from_slice(&mitm_kem.public.0);
        assert!(dialer_init(&alice, &bob.node_id(), &d, &offer).is_err());
    }

    #[test]
    fn listener_rejects_tampered_init() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let (d, hello) = dialer_hello(&alice);
        let (l, offer) = listener_offer(&bob, &hello).unwrap();
        let (_d2, mut init) = dialer_init(&alice, &bob.node_id(), &d, &offer).unwrap();
        init[5] ^= 0x01; // flip a ciphertext byte
        assert!(listener_ack(&bob, l, &init).is_err());
    }

    #[test]
    fn replayed_init_fails_against_a_fresh_listener_nonce() {
        // Record a full handshake, then replay the dialer's init at a new
        // connection. The new offer has a different nonce and ephemeral key, so
        // the recorded signature no longer matches the transcript.
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let recorded = run_in_memory(&alice, &bob);

        let (fresh_listener, _offer) = listener_offer(&bob, &recorded.hello).unwrap();
        assert!(listener_ack(&bob, fresh_listener, &recorded.init).is_err());
    }

    #[test]
    fn listener_rejects_self_connection() {
        let alice = NodeIdentity::generate();
        let (_d, hello) = dialer_hello(&alice);
        assert!(listener_offer(&alice, &hello).is_err());
    }

    #[test]
    fn dialer_rejects_dialing_itself() {
        let alice = NodeIdentity::generate();
        let (d, hello) = dialer_hello(&alice);
        // Offer built by a different node, but the caller asked for its own id.
        let bob = NodeIdentity::generate();
        let (_l, offer) = listener_offer(&bob, &hello).unwrap();
        assert!(dialer_init(&alice, &alice.node_id(), &d, &offer).is_err());
    }

    #[test]
    fn wrong_length_and_wrong_type_messages_are_rejected() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        assert!(listener_offer(&bob, &[]).is_err());
        assert!(listener_offer(&bob, &[MSG_HELLO; 10]).is_err());

        let (d, hello) = dialer_hello(&alice);
        let mut bad_type = hello.clone();
        bad_type[0] = MSG_INIT;
        assert!(listener_offer(&bob, &bad_type).is_err());

        let (l, offer) = listener_offer(&bob, &hello).unwrap();
        assert!(dialer_init(&alice, &bob.node_id(), &d, &offer[..offer.len() - 1]).is_err());
        assert!(listener_ack(&bob, l, &[MSG_INIT]).is_err());
        assert!(dialer_finish(
            DialerAfterInit {
                transcript_after_init: [0u8; 32],
                shared: [0u8; 32],
                listener_key: bob.public_key().clone(),
            },
            &[MSG_ACK, 0, 0],
        )
        .is_err());
    }

    #[test]
    fn dialer_rejects_forged_ack() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let mallory = NodeIdentity::generate();
        let (d, hello) = dialer_hello(&alice);
        let (l, offer) = listener_offer(&bob, &hello).unwrap();
        let (d2, init) = dialer_init(&alice, &bob.node_id(), &d, &offer).unwrap();
        let (_session, mut ack) = listener_ack(&bob, l, &init).unwrap();

        // Replace bob's ack signature with one from a different key.
        let forged = mallory.sign(&ack_signing_bytes(&d2.transcript_after_init));
        ack.truncate(1);
        ack.extend_from_slice(&forged.0);
        assert!(dialer_finish(d2, &ack).is_err());
    }

    #[test]
    fn dropped_connection_fails_instead_of_hanging() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let (mut c, s) = pipe_pair();
        drop(s); // the peer hangs up before answering
        let res = dial(&mut c, &alice, &bob.node_id());
        assert!(res.is_err());
    }

    #[test]
    fn handshake_restores_stream_timeouts() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let bob_id = bob.node_id();
        let (mut c, mut s) = pipe_pair();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let server = thread::spawn(move || accept(&mut s, &bob).unwrap());
        dial(&mut c, &alice, &bob_id).unwrap();
        server.join().unwrap();

        assert_eq!(c.read_timeout().unwrap(), Some(Duration::from_secs(3)));
    }

    #[test]
    fn session_keys_differ_between_handshakes() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let bob_id = bob.node_id();

        let mut wires = Vec::new();
        for _ in 0..2 {
            let (mut c, mut s) = pipe_pair();
            let bob = bob.clone();
            let server = thread::spawn(move || accept(&mut s, &bob).unwrap());
            let mut client = dial(&mut c, &alice, &bob_id).unwrap();
            server.join().unwrap();
            wires.push(client.encrypt_frame(b"same plaintext").unwrap());
        }
        assert_ne!(wires[0], wires[1]);
    }
}
