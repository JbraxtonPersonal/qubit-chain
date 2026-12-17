//! AEAD session cipher for the encrypted gossip transport.
//!
//! ChaCha20-Poly1305 with two independent keys per session, one for each
//! direction, derived from the handshake's master secret with HKDF-SHA256.
//!
//! Why two keys: a nonce must never repeat under one key. Each side counts its
//! own messages from zero, so with a single shared key both sides would encrypt
//! their first message under the same key and nonce. Splitting by direction
//! makes each (key, nonce) pair unique by construction.
//!
//! The receiver accepts only the exact next counter. TCP delivers in order, so
//! any other value is a replay, a reordering or an injected frame, and a
//! rejected frame changes no state.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;

use crate::kem::KemSharedSecret;

pub const SESSION_NONCE_LEN: usize = 12;
/// Bytes of per-frame header: the sender's message counter.
pub const FRAME_COUNTER_LEN: usize = 8;
const TAG_LEN: usize = 16;
/// A session is torn down (the peers reconnect and run a fresh handshake) well
/// before the counter could wrap or one key encrypts an unreasonable volume.
pub const MAX_MESSAGES_PER_SESSION: u64 = 1 << 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AeadError {
    TooShort,
    DecryptFailed,
    /// Counter does not match the next expected one (replay, gap or reorder).
    BadSequence,
    /// The session hit its message limit and must be re-established.
    Exhausted,
}

/// Which end of the connection this cipher is for. Fixes which directional key
/// is used to send and which to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Dialer,
    Listener,
}

pub struct SessionCipher {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    send_counter: u64,
    recv_counter: u64,
}

/// Deliberately prints no key material.
impl fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCipher")
            .field("send_counter", &self.send_counter)
            .field("recv_counter", &self.recv_counter)
            .finish_non_exhaustive()
    }
}

impl SessionCipher {
    pub fn new(master: KemSharedSecret, role: Role) -> Self {
        let dialer_to_listener = derive_key(&master, b"qubit-gossip-v2 dialer->listener");
        let listener_to_dialer = derive_key(&master, b"qubit-gossip-v2 listener->dialer");
        let (send, recv) = match role {
            Role::Dialer => (dialer_to_listener, listener_to_dialer),
            Role::Listener => (listener_to_dialer, dialer_to_listener),
        };
        Self {
            send: ChaCha20Poly1305::new_from_slice(&send).expect("32-byte key"),
            recv: ChaCha20Poly1305::new_from_slice(&recv).expect("32-byte key"),
            send_counter: 0,
            recv_counter: 0,
        }
    }

    /// Frame layout: 8-byte little-endian counter, then ciphertext and tag.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, AeadError> {
        if self.send_counter >= MAX_MESSAGES_PER_SESSION {
            return Err(AeadError::Exhausted);
        }
        let counter = self.send_counter;
        let ciphertext = self
            .send
            .encrypt(&counter_nonce(counter), plaintext)
            .map_err(|_| AeadError::Exhausted)?;
        self.send_counter += 1;

        let mut out = Vec::with_capacity(FRAME_COUNTER_LEN + ciphertext.len());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, AeadError> {
        if data.len() < FRAME_COUNTER_LEN + TAG_LEN {
            return Err(AeadError::TooShort);
        }
        let mut counter_bytes = [0u8; FRAME_COUNTER_LEN];
        counter_bytes.copy_from_slice(&data[..FRAME_COUNTER_LEN]);
        // Checked before any crypto work so a replayed frame is cheap to refuse.
        if u64::from_le_bytes(counter_bytes) != self.recv_counter {
            return Err(AeadError::BadSequence);
        }
        let plaintext = self
            .recv
            .decrypt(
                &counter_nonce(self.recv_counter),
                &data[FRAME_COUNTER_LEN..],
            )
            .map_err(|_| AeadError::DecryptFailed)?;
        // Only an authenticated frame advances the counter.
        self.recv_counter += 1;
        Ok(plaintext)
    }
}

fn derive_key(master: &KemSharedSecret, label: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut okm = [0u8; 32];
    hk.expand(label, &mut okm)
        .expect("HKDF expand fits 32 bytes");
    okm
}

fn counter_nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; SESSION_NONCE_LEN];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SessionCipher, SessionCipher) {
        let master = [7u8; 32];
        (
            SessionCipher::new(master, Role::Dialer),
            SessionCipher::new(master, Role::Listener),
        )
    }

    #[test]
    fn roundtrip_in_both_directions() {
        let (mut dialer, mut listener) = pair();
        let a = dialer.encrypt(b"to listener").unwrap();
        assert_eq!(listener.decrypt(&a).unwrap(), b"to listener");
        let b = listener.encrypt(b"to dialer").unwrap();
        assert_eq!(dialer.decrypt(&b).unwrap(), b"to dialer");
    }

    /// The old bug: both sides sent message 0 under the same key and nonce.
    #[test]
    fn first_message_each_way_uses_different_keys() {
        let (mut dialer, mut listener) = pair();
        let a = dialer.encrypt(b"same plaintext").unwrap();
        let b = listener.encrypt(b"same plaintext").unwrap();
        assert_eq!(a[..FRAME_COUNTER_LEN], b[..FRAME_COUNTER_LEN]);
        assert_ne!(a[FRAME_COUNTER_LEN..], b[FRAME_COUNTER_LEN..]);
    }

    #[test]
    fn a_frame_cannot_be_reflected_back_to_its_sender() {
        let (mut dialer, _listener) = pair();
        // The counter matches (both are 0), so only the direction keys stop it.
        let a = dialer.encrypt(b"hello").unwrap();
        assert_eq!(dialer.decrypt(&a), Err(AeadError::DecryptFailed));
    }

    #[test]
    fn replayed_frame_is_rejected() {
        let (mut dialer, mut listener) = pair();
        let a = dialer.encrypt(b"pay 1").unwrap();
        assert!(listener.decrypt(&a).is_ok());
        assert_eq!(listener.decrypt(&a), Err(AeadError::BadSequence));
    }

    #[test]
    fn skipped_or_reordered_frames_are_rejected() {
        let (mut dialer, mut listener) = pair();
        let first = dialer.encrypt(b"one").unwrap();
        let second = dialer.encrypt(b"two").unwrap();
        assert_eq!(listener.decrypt(&second), Err(AeadError::BadSequence));
        assert!(listener.decrypt(&first).is_ok());
        assert!(listener.decrypt(&second).is_ok());
    }

    #[test]
    fn failed_authentication_does_not_advance_the_counter() {
        let (mut dialer, mut listener) = pair();
        let mut bad = dialer.encrypt(b"hello").unwrap();
        let good = bad.clone();
        *bad.last_mut().unwrap() ^= 0xFF;
        assert_eq!(listener.decrypt(&bad), Err(AeadError::DecryptFailed));
        assert_eq!(listener.decrypt(&good).unwrap(), b"hello");
    }

    #[test]
    fn tampered_counter_is_rejected() {
        let (mut dialer, mut listener) = pair();
        let mut frame = dialer.encrypt(b"hello").unwrap();
        frame[0] ^= 1;
        assert!(listener.decrypt(&frame).is_err());
    }

    #[test]
    fn short_frames_are_rejected() {
        let (_d, mut listener) = pair();
        assert_eq!(listener.decrypt(&[0u8; 5]), Err(AeadError::TooShort));
        assert_eq!(
            listener.decrypt(&[0u8; FRAME_COUNTER_LEN + TAG_LEN - 1]),
            Err(AeadError::TooShort)
        );
    }

    #[test]
    fn session_stops_at_the_message_limit() {
        let (mut dialer, _l) = pair();
        dialer.send_counter = MAX_MESSAGES_PER_SESSION;
        assert_eq!(dialer.encrypt(b"x"), Err(AeadError::Exhausted));
    }

    #[test]
    fn ciphertext_differs_from_plaintext() {
        let (mut dialer, _l) = pair();
        let plain = [2u8];
        let enc = dialer.encrypt(&plain).unwrap();
        assert_ne!(
            &enc[FRAME_COUNTER_LEN..FRAME_COUNTER_LEN + 1],
            plain.as_slice()
        );
    }

    #[test]
    fn debug_output_contains_no_key_bytes() {
        let (dialer, _l) = pair();
        let shown = format!("{dialer:?}");
        assert!(shown.contains("SessionCipher"));
        assert!(!shown.contains("send:") && !shown.contains("recv:"));
    }
}
