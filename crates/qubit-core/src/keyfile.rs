//! Per-validator private key file: load, generate, and permission checks.
//!
//! Production nodes store ML-DSA-65 + ML-KEM-768 seeds in a single file
//! (default `/etc/qubit/validator.key` via deploy templates). If the file is
//! absent at startup, a cryptographically random keypair is generated and written
//! with mode `0600` (owner read/write only).

use std::fs;
use std::path::Path;

#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use qubit_crypto::{
    DsaKeypair, KemKeypair, DSA_SEED_LEN, KEM_SEED_LEN,
};

use crate::error::CoreError;
use crate::validator_set::hex_encode;

const MAGIC: &[u8; 8] = b"QBTKEY01";
const FILE_LEN: usize = 8 + DSA_SEED_LEN + KEM_SEED_LEN;

/// Local validator signing + transport keys loaded from disk.
#[derive(Clone, Debug)]
pub struct ValidatorKeyMaterial {
    pub dsa: DsaKeypair,
    pub kem: KemKeypair,
}

impl ValidatorKeyMaterial {
    /// Load an existing key file or generate and persist a new one.
    pub fn load_or_generate(path: &Path) -> Result<Self, CoreError> {
        if path.exists() {
            Self::load(path)
        } else {
            let material = Self::generate();
            material.write(path)?;
            Ok(material)
        }
    }

    /// Generate a fresh random keypair (never derived from validator id).
    pub fn generate() -> Self {
        Self {
            dsa: DsaKeypair::generate(),
            kem: KemKeypair::generate(),
        }
    }

    /// Deterministic dev/test material — **not** for production.
    pub fn dev_derived(validator_id: u8) -> Self {
        use crate::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
        Self {
            dsa: dev_validator_keypair(validator_id),
            kem: dev_validator_kem_keypair(validator_id),
        }
    }

    pub fn load(path: &Path) -> Result<Self, CoreError> {
        check_private_permissions(path)?;
        let bytes = fs::read(path).map_err(|e| CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!("read key file: {e}"),
        })?;
        if bytes.len() != FILE_LEN {
            return Err(CoreError::KeyFile {
                path: path.display().to_string(),
                reason: format!(
                    "invalid key file length {} (expected {FILE_LEN})",
                    bytes.len()
                ),
            });
        }
        if &bytes[..8] != MAGIC {
            return Err(CoreError::KeyFile {
                path: path.display().to_string(),
                reason: "invalid key file magic".into(),
            });
        }
        let mut dsa_seed = [0u8; DSA_SEED_LEN];
        dsa_seed.copy_from_slice(&bytes[8..8 + DSA_SEED_LEN]);
        let mut kem_seed = [0u8; KEM_SEED_LEN];
        kem_seed.copy_from_slice(&bytes[8 + DSA_SEED_LEN..]);
        Ok(Self {
            dsa: DsaKeypair::from_seed(dsa_seed),
            kem: KemKeypair::from_seed(kem_seed),
        })
    }

    pub fn write(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| CoreError::KeyFile {
                    path: path.display().to_string(),
                    reason: format!("create parent dir: {e}"),
                })?;
            }
        }

        let mut buf = Vec::with_capacity(FILE_LEN);
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&self.dsa.seed());
        buf.extend_from_slice(&self.kem.seed());

        write_private_file(path, &buf)?;
        check_private_permissions(path)?;
        Ok(())
    }

    /// Export public keys as validator-set line fields for the genesis ceremony.
    pub fn export_pubkey_line(&self, validator_id: u8) -> String {
        format!(
            "{validator_id} dsa={} kem={}",
            hex_encode(&self.dsa.public.0),
            hex_encode(&self.kem.public.0),
        )
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| CoreError::KeyFile {
                path: path.display().to_string(),
                reason: format!("create key file: {e}"),
            })?;
        file.write_all(bytes).map_err(|e| CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!("write key file: {e}"),
        })?;
        return Ok(());
    }

    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|e| CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!("write key file: {e}"),
        })?;
        Ok(())
    }
}

/// True if a Unix mode grants any group/other access (i.e. not 0600-or-tighter).
///
/// Kept as a pure function so the rejection rule is unit-testable on every
/// platform, even though the mode bits it inspects only exist on Unix.
#[cfg(any(unix, test))]
fn permissions_too_open(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// Map a mode to a decode error if it is too open. Shared by the Unix stat path
/// and cross-platform tests so both exercise the exact same guard.
#[cfg(any(unix, test))]
fn reject_if_too_open(mode: u32, path: &Path) -> Result<(), CoreError> {
    if permissions_too_open(mode) {
        return Err(CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!(
                "key file permissions {mode:#o} are too open (must be 0600 or tighter)"
            ),
        });
    }
    Ok(())
}

/// Refuse to load key material if permissions are too open (Unix only).
///
/// Windows lacks POSIX mode bits; enforcement there relies on NTFS ACLs which
/// this project does not manage. Deploy targets are Linux (systemd/ufw), so the
/// check is a genuine guard on the machines that run validators and a no-op on
/// Windows dev boxes.
fn check_private_permissions(path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        let meta = fs::metadata(path).map_err(|e| CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!("stat key file: {e}"),
        })?;
        reject_if_too_open(meta.permissions().mode(), path)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Unique per call so parallel tests never share (and clobber) a key file.
    fn temp_key() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("qubit-key-{}-{n}.bin", std::process::id()))
    }

    #[test]
    fn generate_write_load_roundtrip() {
        let path = temp_key();
        let _ = fs::remove_file(&path);
        let a = ValidatorKeyMaterial::generate();
        a.write(&path).unwrap();
        let b = ValidatorKeyMaterial::load(&path).unwrap();
        assert_eq!(a.dsa.public, b.dsa.public);
        assert_eq!(a.kem.public, b.kem.public);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn load_or_generate_creates_file() {
        let path = temp_key();
        let _ = fs::remove_file(&path);
        let _ = ValidatorKeyMaterial::load_or_generate(&path).unwrap();
        assert!(path.exists());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn dev_derived_is_stable() {
        let a = ValidatorKeyMaterial::dev_derived(2);
        let b = ValidatorKeyMaterial::dev_derived(2);
        assert_eq!(a.dsa.public, b.dsa.public);
    }

    // The permission RULE is platform-independent and tested everywhere so there
    // is real output on the Windows dev box; the actual filesystem enforcement
    // (below) is Unix-only because Windows has no POSIX mode bits.
    #[test]
    fn loose_permissions_are_rejected_by_guard() {
        let path = temp_key();
        for loose in [0o644u32, 0o640, 0o604, 0o777, 0o601] {
            match reject_if_too_open(loose, &path) {
                Err(CoreError::KeyFile { reason, .. }) => {
                    assert!(reason.contains("too open"), "reason: {reason}");
                }
                other => panic!("expected rejection for {loose:#o}, got {other:?}"),
            }
        }
    }

    #[test]
    fn tight_permissions_are_accepted_by_guard() {
        let path = temp_key();
        for tight in [0o600u32, 0o400, 0o000] {
            assert!(
                reject_if_too_open(tight, &path).is_ok(),
                "mode {tight:#o} should be accepted"
            );
        }
    }

    // End-to-end: a real 0644 key file on disk is refused by `load`. Unix-only
    // because chmod/mode bits do not exist on Windows.
    #[cfg(unix)]
    #[test]
    fn load_rejects_loose_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir()
            .join(format!("qubit-loose-{}.bin", std::process::id()));
        let _ = fs::remove_file(&path);

        let material = ValidatorKeyMaterial::generate();
        material.write(&path).unwrap();
        // write() enforces 0600; deliberately loosen to simulate operator error.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        match ValidatorKeyMaterial::load(&path) {
            Err(CoreError::KeyFile { reason, .. }) => {
                assert!(reason.contains("too open"), "reason: {reason}");
            }
            other => panic!("expected loose-permission rejection, got {other:?}"),
        }
        let _ = fs::remove_file(path);
    }
}
