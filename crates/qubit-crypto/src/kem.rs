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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublicKey(pub [u8; KEM_PUBKEY_LEN]);

#[derive(Clone, Debug)]
pub struct KemSecretKey([u8; KEM_SEED_LEN]);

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

    pub fn decapsulate(&self, ct: &KemCiphertext) -> KemSharedSecret {
        let seed: Seed = self.secret.0.into();
        let dk = DecapsulationKey768::from_seed(seed);
        let ciphertext: Ciphertext<MlKem768> = ct.0.into();
        dk.decapsulate(&ciphertext).into()
    }
}

impl KemPublicKey {
    pub fn encapsulate(&self) -> (KemCiphertext, KemSharedSecret) {
        let key: Array<u8, _> = self.0.into();
        let ek = EncapsulationKey768::new(&key).expect("valid public key");
        let (ct, shared) = ek.encapsulate();
        let ct_bytes: [u8; KEM_CT_LEN] = ct.into();
        (KemCiphertext(ct_bytes), shared.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_roundtrip() {
        let kp = KemKeypair::generate();
        let (ct, send) = kp.public.encapsulate();
        let recv = kp.decapsulate(&ct);
        assert_eq!(send, recv);
    }
}
