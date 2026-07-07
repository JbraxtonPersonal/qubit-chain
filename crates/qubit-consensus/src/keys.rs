use qubit_crypto::{DsaKeypair, DsaPublicKey, DsaSignature, KemKeypair, KemPublicKey};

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
    let mut seed = [0u8; qubit_crypto::KEM_SEED_LEN];
    seed[0] = 0xB0 | id;
    KemKeypair::from_seed(seed)
}

pub fn validator_kem_public_key(id: ValidatorId) -> KemPublicKey {
    validator_kem_keypair(id).public
}

pub fn verify(id: ValidatorId, message: &[u8], signature: &[u8; qubit_crypto::DSA_SIG_LEN]) -> bool {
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
