//! ML-KEM handshake and encrypted session state.

use std::io::{self, Read, Write};
use std::net::TcpStream;

use qubit_core::validator_set::ValidatorSetKeys;
use qubit_crypto::{DsaSignature, KemCiphertext, SessionCipher, DSA_SIG_LEN, KEM_CT_LEN};

use crate::identity::GossipIdentity;
use crate::transport::TransportError;

const HANDSHAKE_DOMAIN_INIT: &[u8] = b"qubit-gossip-handshake/v1/init";
const HANDSHAKE_DOMAIN_ACK: &[u8] = b"qubit-gossip-handshake/v1/ack";

const WIRE_HANDSHAKE: u8 = 0x00;
const WIRE_ENCRYPTED: u8 = 0x01;

const HS_INIT: u8 = 0x01;
const HS_ACK: u8 = 0x02;

pub struct EncryptedSession {
    cipher: SessionCipher,
    pub peer_id: u8,
}

impl EncryptedSession {
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Vec<u8> {
        encrypt_frame_with(&mut self.cipher, plaintext)
    }

    pub fn decrypt_payload(&mut self, wire_body: &[u8]) -> Result<Vec<u8>, TransportError> {
        decrypt_payload_with(&mut self.cipher, wire_body)
    }
}

/// Wire framing for an encrypted message. Shared by every handshake version so
/// both produce byte-identical frames and a plaintext frame is refused the same way.
pub(crate) fn encrypt_frame_with(cipher: &mut SessionCipher, plaintext: &[u8]) -> Vec<u8> {
    let body = cipher.encrypt(plaintext);
    let mut frame = Vec::with_capacity(4 + 1 + body.len());
    let len = (1 + body.len()) as u32;
    frame.extend_from_slice(&len.to_le_bytes());
    frame.push(WIRE_ENCRYPTED);
    frame.extend_from_slice(&body);
    frame
}

pub(crate) fn decrypt_payload_with(
    cipher: &mut SessionCipher,
    wire_body: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if wire_body.first() != Some(&WIRE_ENCRYPTED) {
        return Err(TransportError::Handshake(
            "expected encrypted frame, refusing plaintext".into(),
        ));
    }
    cipher
        .decrypt(&wire_body[1..])
        .map_err(|e| TransportError::Crypto(format!("{e:?}")))
}

/// Outbound dialer: encapsulate to peer KEM pk, sign init, verify ack.
pub fn handshake_outbound(
    stream: &mut TcpStream,
    local: &GossipIdentity,
    peer_id: u8,
    validator_set: &ValidatorSetKeys,
) -> Result<EncryptedSession, TransportError> {
    let peer_kem = validator_set.kem(peer_id);
    let (ct, shared) = peer_kem.encapsulate();
    let init = build_init(local.validator_id, &ct, local)?;
    write_handshake_frame(stream, &init)?;

    let ack = read_handshake_frame(stream)?;
    verify_ack(&ack, peer_id, &init, validator_set)?;

    Ok(EncryptedSession {
        cipher: SessionCipher::new(shared),
        peer_id,
    })
}

/// Inbound acceptor: verify init, decapsulate, sign ack.
pub fn handshake_inbound(
    stream: &mut TcpStream,
    local: &GossipIdentity,
    validator_set: &ValidatorSetKeys,
) -> Result<EncryptedSession, TransportError> {
    let init = read_handshake_frame(stream)?;
    let peer_id = parse_init(&init, local, validator_set)?;
    let ct = kem_ct_from_init(&init)?;
    let shared = local.kem.decapsulate(&ct);

    let ack = build_ack(local.validator_id, &init, local)?;
    write_handshake_frame(stream, &ack)?;

    Ok(EncryptedSession {
        cipher: SessionCipher::new(shared),
        peer_id,
    })
}

fn build_init(
    sender_id: u8,
    ct: &KemCiphertext,
    local: &GossipIdentity,
) -> Result<Vec<u8>, TransportError> {
    let mut msg = Vec::with_capacity(1 + 1 + KEM_CT_LEN);
    msg.push(HS_INIT);
    msg.push(sender_id);
    msg.extend_from_slice(&ct.0);

    let sig = local.dsa.sign(&init_transcript(sender_id, ct));
    msg.extend_from_slice(&sig.0);
    Ok(msg)
}

fn build_ack(
    sender_id: u8,
    init: &[u8],
    local: &GossipIdentity,
) -> Result<Vec<u8>, TransportError> {
    let mut msg = Vec::with_capacity(1 + 1 + DSA_SIG_LEN);
    msg.push(HS_ACK);
    msg.push(sender_id);
    let sig = local.dsa.sign(&ack_transcript(init, sender_id));
    msg.extend_from_slice(&sig.0);
    Ok(msg)
}

fn parse_init(
    init: &[u8],
    local: &GossipIdentity,
    validator_set: &ValidatorSetKeys,
) -> Result<u8, TransportError> {
    if init.len() != 1 + 1 + KEM_CT_LEN + DSA_SIG_LEN {
        return Err(TransportError::Handshake("invalid init length".into()));
    }
    if init[0] != HS_INIT {
        return Err(TransportError::Handshake("expected init".into()));
    }
    let peer_id = init[1];
    if peer_id == local.validator_id {
        return Err(TransportError::Handshake("self connection".into()));
    }
    if peer_id >= 4 {
        return Err(TransportError::Handshake("invalid validator id".into()));
    }

    let ct_start = 2;
    let ct_end = ct_start + KEM_CT_LEN;
    let mut ct_bytes = [0u8; KEM_CT_LEN];
    ct_bytes.copy_from_slice(&init[ct_start..ct_end]);
    let ct = KemCiphertext(ct_bytes);

    let mut sig_bytes = [0u8; DSA_SIG_LEN];
    sig_bytes.copy_from_slice(&init[ct_end..]);
    let peer_pk = validator_set.dsa(peer_id);
    if !peer_pk.verify(&init_transcript(peer_id, &ct), &DsaSignature(sig_bytes)) {
        return Err(TransportError::Handshake("init signature invalid".into()));
    }
    Ok(peer_id)
}

fn kem_ct_from_init(init: &[u8]) -> Result<KemCiphertext, TransportError> {
    let mut ct_bytes = [0u8; KEM_CT_LEN];
    ct_bytes.copy_from_slice(&init[2..2 + KEM_CT_LEN]);
    Ok(KemCiphertext(ct_bytes))
}

fn verify_ack(
    ack: &[u8],
    expected_peer: u8,
    init: &[u8],
    validator_set: &ValidatorSetKeys,
) -> Result<(), TransportError> {
    if ack.len() != 1 + 1 + DSA_SIG_LEN {
        return Err(TransportError::Handshake("invalid ack length".into()));
    }
    if ack[0] != HS_ACK {
        return Err(TransportError::Handshake("expected ack".into()));
    }
    let peer_id = ack[1];
    if peer_id != expected_peer {
        return Err(TransportError::Handshake("unexpected ack peer id".into()));
    }
    let mut sig_bytes = [0u8; DSA_SIG_LEN];
    sig_bytes.copy_from_slice(&ack[2..]);
    let peer_pk = validator_set.dsa(peer_id);
    if !peer_pk.verify(&ack_transcript(init, peer_id), &DsaSignature(sig_bytes)) {
        return Err(TransportError::Handshake("ack signature invalid".into()));
    }
    Ok(())
}

fn init_transcript(sender_id: u8, ct: &KemCiphertext) -> Vec<u8> {
    let mut t = Vec::with_capacity(HANDSHAKE_DOMAIN_INIT.len() + 1 + KEM_CT_LEN);
    t.extend_from_slice(HANDSHAKE_DOMAIN_INIT);
    t.push(sender_id);
    t.extend_from_slice(&ct.0);
    t
}

fn ack_transcript(init: &[u8], sender_id: u8) -> Vec<u8> {
    let mut t = Vec::with_capacity(HANDSHAKE_DOMAIN_ACK.len() + init.len() + 1);
    t.extend_from_slice(HANDSHAKE_DOMAIN_ACK);
    t.extend_from_slice(init);
    t.push(sender_id);
    t
}

pub(crate) fn write_handshake_frame(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    let len = (1 + payload.len()) as u32;
    let mut frame = Vec::with_capacity(4 + 1 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.push(WIRE_HANDSHAKE);
    frame.extend_from_slice(payload);
    stream.write_all(&frame)?;
    stream.flush()
}

pub(crate) fn read_handshake_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    read_exact(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len < 2 || len > 64 * 1024 {
        return Err(TransportError::Handshake(
            "handshake frame bad length".into(),
        ));
    }
    let mut body = vec![0u8; len];
    read_exact(stream, &mut body)?;
    if body[0] != WIRE_HANDSHAKE {
        return Err(TransportError::Handshake(
            "expected handshake wire marker".into(),
        ));
    }
    Ok(body[1..].to_vec())
}

pub(crate) fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = stream.read(&mut buf[off..])?;
        // A read of 0 bytes means the peer closed the connection. Without this
        // check the loop spins forever on a dropped handshake, which on an open
        // network lets any peer pin a CPU core by connecting and hanging up.
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-read",
            ));
        }
        off += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use crate::codec::{decode_frame, encode_frame};
    use crate::NetworkMessage;
    use qubit_core::account::Address;
    use qubit_core::dev_keypair;
    use qubit_core::transaction::{SignedTransaction, Transaction};

    use qubit_core::ValidatorSetKeys;

    fn dev_set() -> ValidatorSetKeys {
        ValidatorSetKeys::dev_derived()
    }

    fn pipe_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (server, _) = listener.accept().unwrap();
        (client.join().unwrap(), server)
    }

    #[test]
    fn handshake_roundtrip() {
        let alice = GossipIdentity::from_validator(0);
        let bob = GossipIdentity::from_validator(1);

        let set = dev_set();
        let set_srv = set.clone();

        let (mut c_stream, mut s_stream) = pipe_pair();

        let server = thread::spawn(move || handshake_inbound(&mut s_stream, &bob, &set_srv));
        let client = handshake_outbound(&mut c_stream, &alice, 1, &set).unwrap();
        let server = server.join().unwrap().unwrap();

        assert_eq!(client.peer_id, 1);
        assert_eq!(server.peer_id, 0);
    }

    #[test]
    fn encrypted_message_roundtrip_over_tcp() {
        let alice = GossipIdentity::from_validator(0);
        let bob = GossipIdentity::from_validator(1);

        let set = dev_set();
        let set_srv = set.clone();

        let (mut c_stream, mut s_stream) = pipe_pair();

        let server = thread::spawn(move || {
            let mut session = handshake_inbound(&mut s_stream, &bob, &set_srv).unwrap();
            let frame = read_wire_frame(&mut s_stream).unwrap();
            let plain = session.decrypt_payload(&frame).unwrap();
            let (msg, _) = decode_frame(&plain).unwrap();
            assert_eq!(msg, NetworkMessage::Ping);
            session
        });

        let mut session = handshake_outbound(&mut c_stream, &alice, 1, &set).unwrap();
        let plain = encode_frame(&NetworkMessage::Ping);
        let wire = session.encrypt_frame(&plain);
        c_stream.write_all(&wire).unwrap();
        c_stream.flush().unwrap();

        server.join().unwrap();
    }

    #[test]
    fn encrypted_payload_not_plaintext_codec() {
        let alice = GossipIdentity::from_validator(0);
        let bob = GossipIdentity::from_validator(1);
        let set = dev_set();
        let set_srv = set.clone();
        let (mut c_stream, mut s_stream) = pipe_pair();

        thread::spawn(move || {
            let _ = handshake_inbound(&mut s_stream, &bob, &set_srv);
        });
        let mut session = handshake_outbound(&mut c_stream, &alice, 1, &set).unwrap();
        let plain = encode_frame(&NetworkMessage::Ping);
        let wire = session.encrypt_frame(&plain);
        // Plain Ping frame payload starts with tag byte 2 after u32 length.
        assert_ne!(wire.get(4), Some(&2));
        assert_eq!(wire.get(4), Some(&WIRE_ENCRYPTED));
    }

    #[test]
    fn ciphertext_does_not_contain_plaintext_transaction_bytes() {
        let alice = GossipIdentity::from_validator(0);
        let bob = GossipIdentity::from_validator(1);
        let set = dev_set();
        let set_srv = set.clone();
        let (mut c_stream, mut s_stream) = pipe_pair();

        thread::spawn(move || {
            let _ = handshake_inbound(&mut s_stream, &bob, &set_srv);
        });
        let mut session = handshake_outbound(&mut c_stream, &alice, 1, &set).unwrap();

        let sender = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx_body = Transaction {
            sender: sender.public.0,
            recipient,
            value: 123,
            nonce: 7,
        };
        let sig = sender.sign(&tx_body.signing_bytes());
        let signed = SignedTransaction {
            tx: tx_body,
            signature: sig.0,
        };

        let msg = NetworkMessage::Transaction(signed);
        let plain = encode_frame(&msg);
        let wire = session.encrypt_frame(&plain);

        // Marker check (flag/marker-based encryption indicator).
        assert_eq!(wire.get(4), Some(&WIRE_ENCRYPTED));

        // Stronger property: ciphertext bytes do not contain plaintext bytes.
        // (This isn't a cryptographic proof, but it's an effective regression check for
        // accidental plaintext send paths.)
        let body = &wire[5..]; // skip u32 length + marker byte
        assert!(
            !contains_subslice(body, &plain),
            "ciphertext contains plaintext frame bytes"
        );
        assert!(
            !contains_subslice(body, &plain[4..]),
            "ciphertext contains plaintext payload bytes"
        );
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || needle.len() > haystack.len() {
            return false;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn read_wire_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
        let mut len_buf = [0u8; 4];
        read_exact(stream, &mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        read_exact(stream, &mut body)?;
        Ok(body)
    }
}
