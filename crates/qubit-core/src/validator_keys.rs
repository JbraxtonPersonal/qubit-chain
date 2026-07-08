//! Validator key helpers.
//!
//! Production verification uses [`crate::validator_set::ValidatorSetKeys`]
//! loaded from a validator-set file. The `dev_*` functions below are
//! deterministic placeholders for CI/tests only (`--dev-keys`).

use qubit_crypto::{
    DsaKeypair, DsaPublicKey, DsaSignature, KemKeypair, KemPublicKey, DSA_SIG_LEN, KEM_SEED_LEN,
};

use crate::validator::ValidatorId;
use crate::validator_set::ValidatorSetKeys;

/// Deterministic ML-DSA-65 keypair for dev/CI tests only.
pub fn dev_validator_keypair(id: ValidatorId) -> DsaKeypair {
    DsaKeypair::from_seed([0xA0 | id; 32])
}

/// Deterministic ML-KEM-768 keypair for dev/CI tests only.
pub fn dev_validator_kem_keypair(id: ValidatorId) -> KemKeypair {
    let mut seed = [0u8; KEM_SEED_LEN];
    seed[0] = 0xB0 | id;
    KemKeypair::from_seed(seed)
}

/// Dev-only alias kept for test harnesses that import `validator_keypair`.
#[inline]
pub fn validator_keypair(id: ValidatorId) -> DsaKeypair {
    dev_validator_keypair(id)
}

#[inline]
pub fn validator_kem_keypair(id: ValidatorId) -> KemKeypair {
    dev_validator_kem_keypair(id)
}

pub fn validator_public_key(id: ValidatorId) -> DsaPublicKey {
    dev_validator_keypair(id).public
}

pub fn validator_kem_public_key(id: ValidatorId) -> KemPublicKey {
    dev_validator_kem_keypair(id).public
}

pub fn verify_validator_signature(
    set: &ValidatorSetKeys,
    id: ValidatorId,
    message: &[u8],
    signature: &[u8; DSA_SIG_LEN],
) -> bool {
    set.dsa(id).verify(message, &DsaSignature(*signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_validator_keys_are_distinct_and_stable() {
        let a = dev_validator_keypair(0);
        let b = dev_validator_keypair(1);
        assert_ne!(a.public.0, b.public.0);
        assert_eq!(dev_validator_keypair(0).public.0, a.public.0);

        let kem_a = dev_validator_kem_keypair(0);
        let kem_b = dev_validator_kem_keypair(1);
        assert_ne!(kem_a.public.0, kem_b.public.0);
        assert_eq!(dev_validator_kem_keypair(0).public.0, kem_a.public.0);
    }
}
