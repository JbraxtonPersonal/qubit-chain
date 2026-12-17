//! Operating-system randomness for protocol nonces.
//!
//! Lives in the crypto crate so the network layer does not need its own RNG
//! dependency, and so every nonce in the codebase comes from one audited source.

use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::OsRng;

/// `N` fresh random bytes from the OS RNG.
///
/// Panics if the OS RNG fails: continuing with predictable nonces would void
/// the replay protection that depends on them, so a crash is the safer outcome.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_differ_between_calls() {
        let a = random_bytes::<32>();
        let b = random_bytes::<32>();
        assert_ne!(a, b);
    }
}
