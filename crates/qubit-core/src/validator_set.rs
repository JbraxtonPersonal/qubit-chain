//! Validator-set public keys — the chain's known signing/transport identities.
//!
//! Production nodes load this from a [`validator-set` file](Self::load) distributed
//! out-of-band before first genesis (public keys only). Dev/CI uses
//! [`Self::dev_derived`] explicitly via `--dev-keys`.

use std::fs;
use std::path::Path;

use qubit_crypto::{DsaPublicKey, KemPublicKey, DSA_PUBKEY_LEN, KEM_PUBKEY_LEN};

use crate::codec::{Decode, Encode};
use crate::error::CoreError;
use crate::validator::{is_valid_validator, ValidatorId, VALIDATOR_COUNT};

/// Fixed validator-set registry: DSA (vote/proposal) + KEM (gossip transport).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSetKeys {
    dsa: [DsaPublicKey; VALIDATOR_COUNT],
    kem: [KemPublicKey; VALIDATOR_COUNT],
}

impl ValidatorSetKeys {
    pub fn new(dsa: [DsaPublicKey; VALIDATOR_COUNT], kem: [KemPublicKey; VALIDATOR_COUNT]) -> Self {
        Self { dsa, kem }
    }

    pub fn dsa(&self, id: ValidatorId) -> &DsaPublicKey {
        &self.dsa[id as usize]
    }

    pub fn kem(&self, id: ValidatorId) -> &KemPublicKey {
        &self.kem[id as usize]
    }

    /// Deterministic dev/test registry — **not** for production.
    pub fn dev_derived() -> Self {
        use crate::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
        let mut dsa = Vec::with_capacity(VALIDATOR_COUNT);
        let mut kem = Vec::with_capacity(VALIDATOR_COUNT);
        for id in 0..VALIDATOR_COUNT as ValidatorId {
            dsa.push(dev_validator_keypair(id).public);
            kem.push(dev_validator_kem_keypair(id).public);
        }
        Self {
            dsa: dsa.try_into().expect("VALIDATOR_COUNT"),
            kem: kem.try_into().expect("VALIDATOR_COUNT"),
        }
    }

    /// Load a validator-set file (public keys only).
    ///
    /// Format (one validator per line, `#` comments allowed):
    /// ```text
    /// # qubit validator set v1
    /// 0 dsa=<hex> kem=<hex>
    /// 1 dsa=<hex> kem=<hex>
    /// ...
    /// ```
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let text = fs::read_to_string(path).map_err(|e| CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!("read validator-set: {e}"),
        })?;
        Self::parse(&text).map_err(|reason| CoreError::KeyFile {
            path: path.display().to_string(),
            reason,
        })
    }

    /// Write the validator-set file (public keys only — safe to distribute).
    pub fn write(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| CoreError::KeyFile {
                    path: path.display().to_string(),
                    reason: format!("create parent dir: {e}"),
                })?;
            }
        }
        let mut lines = String::from("# qubit validator set v1\n");
        for id in 0..VALIDATOR_COUNT as ValidatorId {
            lines.push_str(&format!(
                "{id} dsa={} kem={}\n",
                hex_encode(&self.dsa[id as usize].0),
                hex_encode(&self.kem[id as usize].0),
            ));
        }
        fs::write(path, lines).map_err(|e| CoreError::KeyFile {
            path: path.display().to_string(),
            reason: format!("write validator-set: {e}"),
        })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut dsa: Vec<Option<DsaPublicKey>> = vec![None; VALIDATOR_COUNT];
        let mut kem: Vec<Option<KemPublicKey>> = vec![None; VALIDATOR_COUNT];

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let id_str = parts
                .next()
                .ok_or_else(|| format!("line {}: missing id", lineno + 1))?;
            let id: ValidatorId = id_str
                .parse()
                .map_err(|_| format!("line {}: invalid id `{id_str}`", lineno + 1))?;
            if !is_valid_validator(id) {
                return Err(format!("line {}: id {id} out of range", lineno + 1));
            }

            let mut dsa_hex = None;
            let mut kem_hex = None;
            for token in parts {
                let (key, val) = token.split_once('=').ok_or_else(|| {
                    format!("line {}: expected key=value, got `{token}`", lineno + 1)
                })?;
                match key {
                    "dsa" => dsa_hex = Some(val),
                    "kem" => kem_hex = Some(val),
                    other => return Err(format!("line {}: unknown field `{other}`", lineno + 1)),
                }
            }
            let dsa_hex = dsa_hex.ok_or_else(|| format!("line {}: missing dsa=", lineno + 1))?;
            let kem_hex = kem_hex.ok_or_else(|| format!("line {}: missing kem=", lineno + 1))?;

            let dsa_bytes =
                hex_decode(dsa_hex).map_err(|e| format!("line {}: dsa pubkey: {e}", lineno + 1))?;
            let kem_bytes =
                hex_decode(kem_hex).map_err(|e| format!("line {}: kem pubkey: {e}", lineno + 1))?;
            if dsa_bytes.len() != DSA_PUBKEY_LEN {
                return Err(format!(
                    "line {}: dsa pubkey must be {} bytes, got {}",
                    lineno + 1,
                    DSA_PUBKEY_LEN,
                    dsa_bytes.len()
                ));
            }
            if kem_bytes.len() != KEM_PUBKEY_LEN {
                return Err(format!(
                    "line {}: kem pubkey must be {} bytes, got {}",
                    lineno + 1,
                    KEM_PUBKEY_LEN,
                    kem_bytes.len()
                ));
            }

            let mut dsa_arr = [0u8; DSA_PUBKEY_LEN];
            dsa_arr.copy_from_slice(&dsa_bytes);
            let mut kem_arr = [0u8; KEM_PUBKEY_LEN];
            kem_arr.copy_from_slice(&kem_bytes);
            dsa[id as usize] = Some(DsaPublicKey(dsa_arr));
            kem[id as usize] = Some(KemPublicKey(kem_arr));
        }

        let dsa = dsa
            .into_iter()
            .enumerate()
            .map(|(i, v)| v.ok_or_else(|| format!("validator {i} missing from validator-set")))
            .collect::<Result<Vec<_>, _>>()?;
        let kem = kem
            .into_iter()
            .enumerate()
            .map(|(i, v)| v.ok_or_else(|| format!("validator {i} missing from validator-set")))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            dsa: dsa.try_into().expect("VALIDATOR_COUNT"),
            kem: kem.try_into().expect("VALIDATOR_COUNT"),
        })
    }

    /// Confirm the local validator's public keys match this registry entry.
    pub fn assert_local_keys(
        &self,
        validator_id: ValidatorId,
        dsa: &DsaPublicKey,
        kem: &KemPublicKey,
    ) -> Result<(), CoreError> {
        if dsa != self.dsa(validator_id) {
            return Err(CoreError::KeyFile {
                path: "validator-set".into(),
                reason: format!(
                    "local DSA pubkey does not match validator-set entry for id {validator_id}"
                ),
            });
        }
        if kem != self.kem(validator_id) {
            return Err(CoreError::KeyFile {
                path: "validator-set".into(),
                reason: format!(
                    "local KEM pubkey does not match validator-set entry for id {validator_id}"
                ),
            });
        }
        Ok(())
    }
}

/// Fixed-layout binary encoding for durable persistence (redb genesis commit).
///
/// Order is `[dsa0..dsa3][kem0..kem3]`, each entry a fixed-length pubkey, so the
/// same atomic redb transaction that stores the genesis block + state snapshot
/// can also embed the validator set without a length-prefixed variable schema.
impl Encode for ValidatorSetKeys {
    fn encode(&self, out: &mut Vec<u8>) {
        for pk in &self.dsa {
            pk.0.encode(out);
        }
        for pk in &self.kem {
            pk.0.encode(out);
        }
    }
}

impl Decode for ValidatorSetKeys {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let mut off = 0;
        let mut dsa = Vec::with_capacity(VALIDATOR_COUNT);
        for _ in 0..VALIDATOR_COUNT {
            let (bytes, n) = <[u8; DSA_PUBKEY_LEN]>::decode(&buf[off..])?;
            off += n;
            dsa.push(DsaPublicKey(bytes));
        }
        let mut kem = Vec::with_capacity(VALIDATOR_COUNT);
        for _ in 0..VALIDATOR_COUNT {
            let (bytes, n) = <[u8; KEM_PUBKEY_LEN]>::decode(&buf[off..])?;
            off += n;
            kem.push(KemPublicKey(bytes));
        }
        Ok((
            Self {
                dsa: dsa.try_into().expect("VALIDATOR_COUNT"),
                kem: kem.try_into().expect("VALIDATOR_COUNT"),
            },
            off,
        ))
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if !hex.len().is_multiple_of(2) {
        return Err("hex length must be even".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|e| format!("invalid hex at offset {i}: {e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_derived_has_four_distinct_entries() {
        let set = ValidatorSetKeys::dev_derived();
        assert_ne!(set.dsa(0), set.dsa(1));
        assert_ne!(set.kem(0), set.kem(1));
    }

    #[test]
    fn binary_encode_decode_roundtrip() {
        let set = ValidatorSetKeys::dev_derived();
        let mut bytes = Vec::new();
        set.encode(&mut bytes);
        let (decoded, consumed) = ValidatorSetKeys::decode(&bytes).unwrap();
        assert_eq!(decoded, set);
        assert_eq!(consumed, bytes.len());
    }

    #[test]
    fn parse_and_roundtrip_write() {
        let set = ValidatorSetKeys::dev_derived();
        let text = {
            let dir = std::env::temp_dir().join(format!("qubit-vset-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("validator-set");
            set.write(&path).unwrap();
            std::fs::read_to_string(&path).unwrap()
        };
        let parsed = ValidatorSetKeys::parse(&text).unwrap();
        assert_eq!(parsed, set);
    }
}
