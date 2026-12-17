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
use crate::validator::{ValidatorId, MAX_VALIDATORS, VALIDATOR_COUNT};

/// Validator registry: DSA (vote/proposal) + KEM (gossip transport) keys, one
/// entry per validator, ids `0..len()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSetKeys {
    dsa: Vec<DsaPublicKey>,
    kem: Vec<KemPublicKey>,
}

impl ValidatorSetKeys {
    /// Build a registry from trusted, already-checked key lists. Panics if the
    /// lists disagree in length or the count is not `1..=MAX_VALIDATORS`; use
    /// [`Self::try_new`] for anything that came from outside.
    pub fn new(dsa: impl Into<Vec<DsaPublicKey>>, kem: impl Into<Vec<KemPublicKey>>) -> Self {
        Self::try_new(dsa.into(), kem.into()).expect("valid validator registry")
    }

    pub fn try_new(dsa: Vec<DsaPublicKey>, kem: Vec<KemPublicKey>) -> Result<Self, CoreError> {
        if dsa.len() != kem.len() || dsa.is_empty() || dsa.len() > MAX_VALIDATORS {
            return Err(CoreError::InvalidEncoding);
        }
        Ok(Self { dsa, kem })
    }

    /// Number of validators.
    pub fn len(&self) -> usize {
        self.dsa.len()
    }

    pub fn is_empty(&self) -> bool {
        self.dsa.is_empty()
    }

    pub fn contains(&self, id: ValidatorId) -> bool {
        (id as usize) < self.dsa.len()
    }

    pub fn dsa(&self, id: ValidatorId) -> &DsaPublicKey {
        &self.dsa[id as usize]
    }

    pub fn kem(&self, id: ValidatorId) -> &KemPublicKey {
        &self.kem[id as usize]
    }

    /// Deterministic dev/test registry — **not** for production.
    pub fn dev_derived() -> Self {
        Self::dev_derived_n(VALIDATOR_COUNT)
    }

    /// A dev/test registry of `n` validators (1..=16: the dev seeds differ only
    /// in their low four bits) — **not** for production.
    pub fn dev_derived_n(n: usize) -> Self {
        use crate::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
        assert!(
            (1..=16).contains(&n),
            "dev registries have 1 to 16 validators"
        );
        let mut dsa = Vec::with_capacity(n);
        let mut kem = Vec::with_capacity(n);
        for id in 0..n as ValidatorId {
            dsa.push(dev_validator_keypair(id).public);
            kem.push(dev_validator_kem_keypair(id).public);
        }
        Self::new(dsa, kem)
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
        for id in 0..self.len() as ValidatorId {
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
        let mut dsa: Vec<Option<DsaPublicKey>> = vec![None; MAX_VALIDATORS];
        let mut kem: Vec<Option<KemPublicKey>> = vec![None; MAX_VALIDATORS];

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
            if id as usize >= MAX_VALIDATORS {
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

        // The set is the leading run of listed ids; a gap means a validator was
        // left out by mistake, and so does a listed id after the gap.
        let count = dsa.iter().take_while(|v| v.is_some()).count();
        if count == 0 {
            return Err("validator 0 missing from validator-set".into());
        }
        if let Some(extra) = dsa[count..].iter().position(|v| v.is_some()) {
            return Err(format!(
                "validator {count} missing from validator-set (id {} is listed)",
                count + extra
            ));
        }
        let dsa = dsa.into_iter().take(count).map(|v| v.unwrap()).collect();
        let kem = kem.into_iter().take(count).map(|v| v.unwrap()).collect();
        Self::try_new(dsa, kem).map_err(|e| format!("{e:?}"))
    }

    /// Confirm the local validator's public keys match this registry entry.
    pub fn assert_local_keys(
        &self,
        validator_id: ValidatorId,
        dsa: &DsaPublicKey,
        kem: &KemPublicKey,
    ) -> Result<(), CoreError> {
        if !self.contains(validator_id) {
            return Err(CoreError::KeyFile {
                path: "validator-set".into(),
                reason: format!(
                    "validator id {validator_id} is not in the validator set of {}",
                    self.len()
                ),
            });
        }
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

/// Binary encoding for durable persistence (redb genesis commit): the count,
/// then every DSA key, then every KEM key, each a fixed-length public key.
impl Encode for ValidatorSetKeys {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.dsa.len() as u32).encode(out);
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
        let (count, mut off) = u32::decode(buf)?;
        let count = count as usize;
        // Bound the allocation before trusting the count.
        if count == 0 || count > MAX_VALIDATORS {
            return Err(CoreError::InvalidEncoding);
        }
        let mut dsa = Vec::with_capacity(count);
        for _ in 0..count {
            let (bytes, n) = <[u8; DSA_PUBKEY_LEN]>::decode(&buf[off..])?;
            off += n;
            dsa.push(DsaPublicKey(bytes));
        }
        let mut kem = Vec::with_capacity(count);
        for _ in 0..count {
            let (bytes, n) = <[u8; KEM_PUBKEY_LEN]>::decode(&buf[off..])?;
            off += n;
            kem.push(KemPublicKey(bytes));
        }
        Ok((Self::try_new(dsa, kem)?, off))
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

/// A set of any allowed size built by cycling the 16 distinct dev keys, for
/// tests of size limits that do not depend on the keys being unique.
#[cfg(test)]
pub(crate) fn cycled_dev_set(n: usize) -> ValidatorSetKeys {
    let base = ValidatorSetKeys::dev_derived_n(16);
    let dsa = (0..n)
        .map(|i| base.dsa((i % 16) as u8).clone())
        .collect::<Vec<_>>();
    let kem = (0..n)
        .map(|i| base.kem((i % 16) as u8).clone())
        .collect::<Vec<_>>();
    ValidatorSetKeys::new(dsa, kem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_keys_for_an_id_outside_the_set_are_refused_not_a_panic() {
        let set = ValidatorSetKeys::dev_derived();
        let k = ValidatorSetKeys::dev_derived_n(5);
        assert!(set.assert_local_keys(4, k.dsa(4), k.kem(4)).is_err());
    }

    /// A registry of `n` distinct dev validators (n <= 16: the dev seeds only
    /// differ in their low four bits).
    fn dev_registry(n: usize) -> ValidatorSetKeys {
        use crate::validator_keys::{dev_validator_kem_keypair, dev_validator_keypair};
        let dsa = (0..n as u8)
            .map(|i| dev_validator_keypair(i).public)
            .collect::<Vec<_>>();
        let kem = (0..n as u8)
            .map(|i| dev_validator_kem_keypair(i).public)
            .collect::<Vec<_>>();
        ValidatorSetKeys::new(dsa, kem)
    }

    #[test]
    fn a_registry_can_have_any_size_from_one_to_the_maximum_that_fits() {
        for n in [1usize, 4, 7, 13] {
            let set = dev_registry(n);
            assert_eq!(set.len(), n);
            assert!(set.contains((n - 1) as u8) && !set.contains(n as u8));
            let mut bytes = Vec::new();
            set.encode(&mut bytes);
            let (decoded, used) = ValidatorSetKeys::decode(&bytes).unwrap();
            assert_eq!((decoded, used), (set, bytes.len()));
        }
    }

    #[test]
    fn a_file_with_seven_validators_loads_and_round_trips() {
        let set = dev_registry(7);
        let dir = std::env::temp_dir().join(format!("qubit-vset7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("validator-set");
        set.write(&path).unwrap();
        assert_eq!(ValidatorSetKeys::load(&path).unwrap(), set);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_with_a_missing_validator_in_the_middle_is_refused() {
        let text = std::fs::read_to_string({
            let dir = std::env::temp_dir().join(format!("qubit-vsetgap-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("validator-set");
            dev_registry(5).write(&path).unwrap();
            path
        })
        .unwrap();
        // Drop validator 2 but keep 3 and 4.
        let gapped: String = text
            .lines()
            .filter(|l| !l.starts_with("2 "))
            .map(|l| format!("{l}\n"))
            .collect();
        let err = ValidatorSetKeys::parse(&gapped).unwrap_err();
        assert!(err.contains("validator 2 missing"), "got: {err}");
    }

    #[test]
    fn a_stored_registry_with_an_absurd_count_is_refused_before_allocating() {
        let mut bytes = Vec::new();
        1_000_000u32.encode(&mut bytes);
        assert!(ValidatorSetKeys::decode(&bytes).is_err());
        let mut zero = Vec::new();
        0u32.encode(&mut zero);
        assert!(ValidatorSetKeys::decode(&zero).is_err());
    }

    #[test]
    fn mismatched_key_lists_are_refused() {
        let set = dev_registry(3);
        let dsa = vec![set.dsa(0).clone(), set.dsa(1).clone()];
        let kem = vec![set.kem(0).clone()];
        assert!(ValidatorSetKeys::try_new(dsa, kem).is_err());
        assert!(ValidatorSetKeys::try_new(Vec::new(), Vec::new()).is_err());
    }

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
