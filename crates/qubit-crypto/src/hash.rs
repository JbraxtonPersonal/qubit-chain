use sha3::{Digest, Sha3_256};

pub const HASH_LEN: usize = 32;

pub type Hash256 = [u8; HASH_LEN];

/// Compute SHA3-256 over arbitrary bytes.
pub fn hash256(data: &[u8]) -> Hash256 {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_deterministic() {
        let a = hash256(b"qubit");
        let b = hash256(b"qubit");
        assert_eq!(a, b);
        assert_ne!(a, hash256(b"Qubit"));
    }
}
