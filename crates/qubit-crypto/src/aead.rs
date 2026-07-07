//! AEAD session cipher for encrypted gossip transport.
//!
//! Uses ChaCha20-Poly1305 (RustCrypto, widely audited) with keys derived from
//! ML-KEM shared secrets via HKDF-SHA256. Session keys rotate every
//! [`KEY_ROTATE_INTERVAL`] messages to limit nonce reuse exposure on
//! long-lived TCP connections.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::kem::KemSharedSecret;

pub const SESSION_NONCE_LEN: usize = 12;
/// Re-key after this many messages per epoch (2^16). Conservative bound so
/// counter-based nonces never approach reuse with the same ChaCha key.
pub const KEY_ROTATE_INTERVAL: u64 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AeadError {
    TooShort,
    DecryptFailed,
}

#[derive(Debug, Clone)]
pub struct SessionCipher {
    master: KemSharedSecret,
    epoch: u8,
    send_counter: u64,
    recv_counter: u64,
}

impl SessionCipher {
    pub fn new(master: KemSharedSecret) -> Self {
        Self {
            master,
            epoch: 0,
            send_counter: 0,
            recv_counter: 0,
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        if self.send_counter > 0 && self.send_counter % KEY_ROTATE_INTERVAL == 0 {
            self.epoch = self.epoch.saturating_add(1);
        }
        let key = derive_session_key(&self.master, self.epoch);
        let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("valid key length");
        let nonce = counter_nonce(self.send_counter);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .expect("encryption failed");
        self.send_counter += 1;

        let mut out = Vec::with_capacity(1 + SESSION_NONCE_LEN + ciphertext.len());
        out.push(self.epoch);
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&ciphertext);
        out
    }

    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, AeadError> {
        if data.len() < 1 + SESSION_NONCE_LEN + 16 {
            return Err(AeadError::TooShort);
        }
        let epoch = data[0];
        if epoch > self.epoch {
            self.epoch = epoch;
        }
        let key = derive_session_key(&self.master, epoch);
        let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("valid key length");
        let nonce = Nonce::from_slice(&data[1..1 + SESSION_NONCE_LEN]);
        let plaintext = cipher
            .decrypt(nonce, &data[1 + SESSION_NONCE_LEN..])
            .map_err(|_| AeadError::DecryptFailed)?;
        self.recv_counter += 1;
        if self.recv_counter > 0 && self.recv_counter % KEY_ROTATE_INTERVAL == 0 {
            self.epoch = self.epoch.saturating_add(1);
        }
        Ok(plaintext)
    }
}

fn derive_session_key(master: &KemSharedSecret, epoch: u8) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, master);
    let info = format!("qubit-gossip-v1-{epoch}");
    let mut okm = [0u8; 32];
    hk.expand(info.as_bytes(), &mut okm)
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
    use crate::kem::KemKeypair;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let kp = KemKeypair::generate();
        let (_ct, shared) = kp.public.encapsulate();
        let mut alice = SessionCipher::new(shared);
        let mut bob = SessionCipher::new(shared);

        let plain = b"consensus payload bytes";
        let enc = alice.encrypt(plain);
        let dec = bob.decrypt(&enc).unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn ciphertext_differs_from_plaintext() {
        let kp = KemKeypair::generate();
        let (_ct, shared) = kp.public.encapsulate();
        let mut cipher = SessionCipher::new(shared);
        let plain = [2u8]; // Ping tag in NetworkMessage codec
        let enc = cipher.encrypt(&plain);
        assert_ne!(&enc[1 + SESSION_NONCE_LEN..], plain.as_slice());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let kp = KemKeypair::generate();
        let (_ct, shared) = kp.public.encapsulate();
        let mut alice = SessionCipher::new(shared);
        let mut bob = SessionCipher::new(shared);
        let mut enc = alice.encrypt(b"hello");
        if let Some(last) = enc.last_mut() {
            *last ^= 0xFF;
        }
        assert!(bob.decrypt(&enc).is_err());
    }
}
