use qubit_crypto::{DsaKeypair, DsaPublicKey, DsaSignature};

use crate::validator::ValidatorId;

/// Deterministic ML-DSA-65 keypair for a validator (distinct from account dev keys).
pub fn validator_keypair(id: ValidatorId) -> DsaKeypair {
    DsaKeypair::from_seed([0xA0 | id; 32])
}

pub fn validator_public_key(id: ValidatorId) -> DsaPublicKey {
    validator_keypair(id).public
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
    }
}
