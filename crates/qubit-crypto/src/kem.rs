use ml_kem::{
    array::Array,
    kem::{Decapsulate, Encapsulate, Kem},
    Ciphertext, DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768, Seed,
};

pub const KEM_PUBKEY_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;
pub const KEM_SEED_LEN: usize = 64;
pub const KEM_SHARED_LEN: usize = 32;

pub type KemSharedSecret = [u8; KEM_SHARED_LEN];

/// The bytes are not a valid ML-KEM-768 encapsulation key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemKeyError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublicKey(pub [u8; KEM_PUBKEY_LEN]);

#[derive(Clone)]
pub struct KemSecretKey([u8; KEM_SEED_LEN]);

/// A secret must never reach a log or an error report through `{:?}`.
impl std::fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecretKey(<redacted>)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemCiphertext(pub [u8; KEM_CT_LEN]);

#[derive(Clone, Debug)]
pub struct KemKeypair {
    pub public: KemPublicKey,
    secret: KemSecretKey,
}

impl KemKeypair {
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        Self {
            public: KemPublicKey(ek.to_bytes().into()),
            secret: KemSecretKey(dk.to_bytes().into()),
        }
    }

    pub fn from_seed(seed: [u8; KEM_SEED_LEN]) -> Self {
        let kem_seed: Seed = seed.into();
        let dk = DecapsulationKey768::from_seed(kem_seed);
        let ek = dk.encapsulation_key();
        Self {
            public: KemPublicKey(ek.to_bytes().into()),
            secret: KemSecretKey(seed),
        }
    }

    pub fn decapsulate(&self, ct: &KemCiphertext) -> KemSharedSecret {
        let seed: Seed = self.secret.0.into();
        let dk = DecapsulationKey768::from_seed(seed);
        let ciphertext: Ciphertext<MlKem768> = ct.0.into();
        dk.decapsulate(&ciphertext).into()
    }

    /// Secret seed bytes (for persisting to a key file). Handle with care.
    pub fn seed(&self) -> [u8; KEM_SEED_LEN] {
        self.secret.0
    }
}

impl KemPublicKey {
    pub fn encapsulate(&self) -> (KemCiphertext, KemSharedSecret) {
        self.try_encapsulate().expect("valid public key")
    }

    /// For keys that came from the network: a malformed key is an error, not a
    /// panic that a peer could trigger on demand.
    pub fn try_encapsulate(&self) -> Result<(KemCiphertext, KemSharedSecret), KemKeyError> {
        let key: Array<u8, _> = self.0.into();
        let ek = EncapsulationKey768::new(&key).map_err(|_| KemKeyError)?;
        let (ct, shared) = ek.encapsulate();
        let ct_bytes: [u8; KEM_CT_LEN] = ct.into();
        Ok((KemCiphertext(ct_bytes), shared.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_contains_the_seed() {
        let kp = KemKeypair::from_seed([0xAB; KEM_SEED_LEN]);
        let shown = format!("{kp:?}");
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn malformed_public_key_is_an_error_not_a_panic() {
        // All 0xFF coefficients are out of range for an ML-KEM key.
        let bad = KemPublicKey([0xFF; KEM_PUBKEY_LEN]);
        assert!(bad.try_encapsulate().is_err());
    }

    #[test]
    fn kem_roundtrip() {
        let kp = KemKeypair::generate();
        let (ct, send) = kp.public.encapsulate();
        let recv = kp.decapsulate(&ct);
        assert_eq!(send, recv);
    }

    #[test]
    fn kem_from_seed_is_stable() {
        let seed = [0x42u8; KEM_SEED_LEN];
        let a = KemKeypair::from_seed(seed);
        let b = KemKeypair::from_seed(seed);
        assert_eq!(a.public.0, b.public.0);
    }
}
