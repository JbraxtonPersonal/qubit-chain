//! Post-quantum cryptographic primitives for qubit-chain.
//!
//! - **ML-DSA-65** (FIPS 204) for signatures
//! - **ML-KEM-768** (FIPS 203) for key encapsulation
//! - **SHA3-256** for hashing

pub mod aead;
pub mod dsa;
pub mod hash;
pub mod kem;
pub mod rng;

pub use aead::{AeadError, Role, SessionCipher, FRAME_COUNTER_LEN, MAX_MESSAGES_PER_SESSION};

pub use dsa::{
    DsaKeypair, DsaPublicKey, DsaSecretKey, DsaSignature, DSA_PUBKEY_LEN, DSA_SEED_LEN, DSA_SIG_LEN,
};
pub use hash::{hash256, Hash256};
pub use kem::{
    KemCiphertext, KemKeypair, KemPublicKey, KemSecretKey, KemSharedSecret, KEM_CT_LEN,
    KEM_PUBKEY_LEN, KEM_SEED_LEN,
};
pub use rng::random_bytes;
