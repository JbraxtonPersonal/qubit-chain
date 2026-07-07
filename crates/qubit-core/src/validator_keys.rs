//! Deterministic validator keys (dev/testnet) — the single source of truth.
//!
//! Both consensus (vote/proposal signing) and network (gossip handshake +
//! transport encryption) derive validator keys from here so key derivation has
//! exactly one definition to change for mainnet key management.
//!
//! - ML-DSA-65 keypair: vote/proposal signatures and handshake authentication.
//! - ML-KEM-768 keypair: gossip transport encryption.
//!
//! IMPORTANT: seeds are deterministic dev/testnet placeholders. Real key
//! management (HSM / operator-supplied keys) replaces these before mainnet.

use qubit_crypto::{
    DsaKeypair, DsaPublicKey, DsaSignature, KemKeypair, KemPublicKey, DSA_SIG_LEN, KEM_SEED_LEN,
};

use crate::validator::ValidatorId;

/// Deterministic ML-DSA-65 keypair for a validator (distinct from account dev keys).
pub fn validator_keypair(id: ValidatorId) -> DsaKeypair {
    DsaKeypair::from_seed([0xA0 | id; 32])
}

pub fn validator_public_key(id: ValidatorId) -> DsaPublicKey {
    validator_keypair(id).public
}

/// Deterministic ML-KEM-768 keypair for gossip transport encryption.
pub fn validator_kem_keypair(id: ValidatorId) -> KemKeypair {
    let mut seed = [0u8; KEM_SEED_LEN];
    // Domain-separate from the DSA seed space (`0xA0 | id`) to keep the two key
    // types independent even though both derive from the validator id.
    seed[0] = 0xB0 | id;
    KemKeypair::from_seed(seed)
}

pub fn validator_kem_public_key(id: ValidatorId) -> KemPublicKey {
    validator_kem_keypair(id).public
}

pub fn verify_validator_signature(
    id: ValidatorId,
    message: &[u8],
    signature: &[u8; DSA_SIG_LEN],
) -> bool {
    validator_public_key(id).verify(message, &DsaSignature(*signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_keys_are_distinct_and_stable() {
        let a = validator_keypair(0);
        let b = validator_keypair(1);
        assert_ne!(a.public.0, b.public.0);
        assert_eq!(validator_keypair(0).public.0, a.public.0);

        let kem_a = validator_kem_keypair(0);
        let kem_b = validator_kem_keypair(1);
        assert_ne!(kem_a.public.0, kem_b.public.0);
        assert_eq!(validator_kem_keypair(0).public.0, kem_a.public.0);
    }
}
