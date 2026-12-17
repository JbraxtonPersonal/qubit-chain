use ml_dsa::{
    Generate, KeyExport, Keypair, MlDsa65, Signature, SignatureEncoding, Signer, SigningKey,
    Verifier, VerifyingKey,
};

pub const DSA_PUBKEY_LEN: usize = 1952;
pub const DSA_SIG_LEN: usize = 3309;
pub const DSA_SEED_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaPublicKey(pub [u8; DSA_PUBKEY_LEN]);

#[derive(Clone)]
pub struct DsaSecretKey([u8; DSA_SEED_LEN]);

/// A secret must never reach a log or an error report through `{:?}`.
impl std::fmt::Debug for DsaSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DsaSecretKey(<redacted>)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaSignature(pub [u8; DSA_SIG_LEN]);

#[derive(Clone, Debug)]
pub struct DsaKeypair {
    pub public: DsaPublicKey,
    secret: DsaSecretKey,
}

impl DsaKeypair {
    pub fn generate() -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk = sk.verifying_key();
        let public = DsaPublicKey(vk.to_bytes().into());
        let secret = DsaSecretKey(sk.to_bytes().into());
        Self { public, secret }
    }

    pub fn from_seed(seed: [u8; DSA_SEED_LEN]) -> Self {
        let dsa_seed = ml_dsa::Seed::from(seed);
        let sk = SigningKey::<MlDsa65>::from_seed(&dsa_seed);
        let vk = sk.verifying_key();
        Self {
            public: DsaPublicKey(vk.to_bytes().into()),
            secret: DsaSecretKey(seed),
        }
    }

    pub fn sign(&self, message: &[u8]) -> DsaSignature {
        let seed = ml_dsa::Seed::from(self.secret.0);
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let sig = sk.sign(message);
        DsaSignature(sig.to_bytes().into())
    }

    /// Secret seed bytes (for persisting to a key file). Handle with care.
    pub fn seed(&self) -> [u8; DSA_SEED_LEN] {
        self.secret.0
    }
}

impl DsaPublicKey {
    pub fn from_bytes(bytes: [u8; DSA_PUBKEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn verify(&self, message: &[u8], signature: &DsaSignature) -> bool {
        let enc: ml_dsa::EncodedVerifyingKey<MlDsa65> = self.0.into();
        let vk = VerifyingKey::<MlDsa65>::decode(&enc);
        let sig_enc: ml_dsa::EncodedSignature<MlDsa65> = signature.0.into();
        let sig = match Signature::<MlDsa65>::decode(&sig_enc) {
            Some(sig) => sig,
            None => return false,
        };
        vk.verify(message, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_contains_the_seed() {
        let kp = DsaKeypair::from_seed([0xAB; DSA_SEED_LEN]);
        let shown = format!("{kp:?}");
        assert!(shown.contains("redacted"));
        // A raw seed would print as a run of 0xAB (171) bytes.
        assert!(!shown.contains("171, 171, 171, 171"), "seed bytes printed");
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = DsaKeypair::generate();
        let msg = b"milestone-1";
        let sig = kp.sign(msg);
        assert!(kp.public.verify(msg, &sig));
        assert!(!kp.public.verify(b"tampered", &sig));
    }

    #[test]
    fn deterministic_key_from_seed() {
        let seed = [7u8; 32];
        let a = DsaKeypair::from_seed(seed);
        let b = DsaKeypair::from_seed(seed);
        assert_eq!(a.public, b.public);
    }
}
