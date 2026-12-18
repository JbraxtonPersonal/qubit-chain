//! The genesis file of a real network: who the first validators are, who owns
//! each locked allocation, and what the network is called.
//!
//! Everything else about the launch is a rule of the protocol, not an input:
//! the amounts, the schedules, the fee and issuance numbers. So two operators
//! holding the same file build the same chain, and a file cannot quietly give
//! anyone a different share. A summary of the result (chain id, genesis block
//! hash, state root) lets the operators check they all hold the same one.
//!
//! The file, one directive per line, `#` starts a comment:
//!
//! ```text
//! network qubit-mainnet
//! owner liquidity <64 hex characters>
//! owner treasury  <64 hex characters>
//! owner founder   <64 hex characters>
//! owner awards    <64 hex characters>
//! owner reserve   <64 hex characters>
//! validator 0 dsa=<hex> kem=<hex>
//! validator 1 dsa=<hex> kem=<hex>
//! ```

use crate::account::Address;
use crate::allocation::{launch_grants, launch_validators, LaunchOwners, LAUNCH_SUPPLY};
use crate::block::Block;
use crate::genesis::{dev_accounts, genesis_block};
use crate::protocol::{ProtocolSchedule, STAKING_VERSION};
use crate::state::StateMachine;
use crate::validator::MAX_VALIDATORS;
use crate::validator_set::ValidatorSetKeys;

/// The fewest validators a network may start with. Four is the smallest set
/// that survives one faulty member.
pub const MIN_GENESIS_VALIDATORS: usize = 4;

/// What a launch is made of.
#[derive(Clone, Debug)]
pub struct GenesisSpec {
    pub network: String,
    pub owners: LaunchOwners,
    pub validators: ValidatorSetKeys,
}

/// What anyone holding the file can compare with everyone else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisSummary {
    pub chain_id: [u8; 32],
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub supply: crate::account::Amount,
    pub validators: usize,
    /// One short fingerprint per validator, in genesis order, so each operator
    /// can check that their own key is the one in the file.
    pub fingerprints: Vec<String>,
}

/// A short, readable name for a validator's signing key: 16 hex characters of
/// its hash in groups of four (`a1b2-c3d4-e5f6-0718`). Short enough to read
/// aloud over a call, which is how the ceremony confirms a key was not swapped
/// on the way. It is a check for people, not a security boundary: the full
/// key is what the chain uses.
pub fn key_fingerprint(dsa_public_key: &[u8]) -> String {
    let hash = qubit_crypto::hash256(dsa_public_key);
    let hex: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

impl GenesisSpec {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut network: Option<String> = None;
        let mut owners: [Option<Address>; 5] = [None; 5];
        let mut validator_lines = String::new();

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let at = |msg: &str| format!("line {}: {msg}", lineno + 1);
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let rest = rest.trim();
            match word {
                "network" => {
                    if network.replace(rest.to_string()).is_some() {
                        return Err(at("network is given twice"));
                    }
                }
                "owner" => {
                    let (name, hex) = rest
                        .split_once(char::is_whitespace)
                        .ok_or_else(|| at("expected `owner <name> <address>`"))?;
                    let slot = match name {
                        "liquidity" => 0,
                        "treasury" => 1,
                        "founder" => 2,
                        "awards" => 3,
                        "reserve" => 4,
                        other => return Err(at(&format!("unknown owner `{other}`"))),
                    };
                    let address = Address::from_hex(hex.trim())
                        .map_err(|_| at("address must be 64 hex characters"))?;
                    if owners[slot].replace(address).is_some() {
                        return Err(at(&format!("owner `{name}` is given twice")));
                    }
                }
                "validator" => {
                    validator_lines.push_str(rest);
                    validator_lines.push('\n');
                }
                other => return Err(at(&format!("unknown directive `{other}`"))),
            }
        }

        let network = network.ok_or("missing `network`")?;
        let take = |slot: usize, name: &str| owners[slot].ok_or(format!("missing `owner {name}`"));
        let spec = GenesisSpec {
            network,
            owners: LaunchOwners {
                liquidity: take(0, "liquidity")?,
                treasury: take(1, "treasury")?,
                founder: take(2, "founder")?,
                awards: take(3, "awards")?,
                reserve: take(4, "reserve")?,
            },
            validators: ValidatorSetKeys::parse(&validator_lines)?,
        };
        spec.check()?;
        Ok(spec)
    }

    /// Refuse anything that would make a launch unsafe or meaningless.
    fn check(&self) -> Result<(), String> {
        if self.network.is_empty()
            || !self
                .network
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("network name: lowercase letters, digits and `-` only".into());
        }
        let n = self.validators.len();
        if !(MIN_GENESIS_VALIDATORS..=MAX_VALIDATORS).contains(&n) {
            return Err(format!(
                "a network starts with {MIN_GENESIS_VALIDATORS} to {MAX_VALIDATORS} validators, got {n}"
            ));
        }
        // The dev keys are public. A real network built on one would let
        // anyone sign as that validator or spend that account.
        let dev_set = ValidatorSetKeys::dev_derived_n(16);
        // Count with usize and narrow inside the loop: a set of exactly 256 has
        // ids 0..=255 but `256 as u8` is 0, which would skip every check below.
        for i in 0..n {
            let id = i as u8;
            if (0..16u8).any(|d| dev_set.dsa(d) == self.validators.dsa(id)) {
                return Err(format!("validator {i} uses a public development key"));
            }
            for j in i + 1..n {
                let other = j as u8;
                if self.validators.dsa(id) == self.validators.dsa(other) {
                    return Err(format!("validators {i} and {j} share a signing key"));
                }
                if self.validators.kem(id) == self.validators.kem(other) {
                    return Err(format!("validators {i} and {j} share a transport key"));
                }
            }
        }
        let dev: Vec<Address> = dev_accounts().into_iter().map(|(a, _)| a).collect();
        let o = &self.owners;
        for (name, a) in [
            ("liquidity", o.liquidity),
            ("treasury", o.treasury),
            ("founder", o.founder),
            ("awards", o.awards),
            ("reserve", o.reserve),
        ] {
            if a == Address([0u8; 32]) {
                return Err(format!("owner {name} is the zero address"));
            }
            if dev.contains(&a) {
                return Err(format!("owner {name} is a public development account"));
            }
        }
        Ok(())
    }

    /// The chain this file describes, with its genesis block.
    pub fn build(&self) -> Result<(StateMachine, Block), String> {
        self.check()?;
        let keys: Vec<_> = (0..self.validators.len())
            .map(|i| {
                (
                    self.validators.dsa(i as u8).0,
                    self.validators.kem(i as u8).0,
                )
            })
            .collect();
        let state = StateMachine::new_for_network(&self.network, self.validators.clone())
            .with_protocol_schedule(
                ProtocolSchedule::new(vec![(0, STAKING_VERSION)]).map_err(|e| format!("{e:?}"))?,
            )
            .with_grants(launch_grants(&self.owners, 1))
            .map_err(|e| format!("grants: {e:?}"))?
            .with_locked_validators(&launch_validators(&keys, 1))
            .map_err(|e| format!("validators: {e:?}"))?;
        if state.total_supply() != Some(LAUNCH_SUPPLY) {
            return Err("the launch allocation does not add up to the decided supply".into());
        }
        let block = genesis_block(&state);
        Ok((state, block))
    }

    pub fn summary(&self) -> Result<GenesisSummary, String> {
        let (state, block) = self.build()?;
        Ok(GenesisSummary {
            chain_id: *state.chain_id(),
            block_hash: block.hash(),
            state_root: block.header.state_root,
            supply: LAUNCH_SUPPLY,
            validators: self.validators.len(),
            fingerprints: (0..self.validators.len())
                .map(|i| key_fingerprint(&self.validators.dsa(i as u8).0))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Encode;
    use qubit_crypto::{DsaKeypair, KemKeypair};

    fn hex_of(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn address(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn keys(n: usize) -> String {
        (0..n)
            .map(|i| {
                let dsa = DsaKeypair::generate();
                let kem = KemKeypair::generate();
                format!(
                    "validator {i} dsa={} kem={}\n",
                    hex_of(dsa.public.0),
                    hex_of(kem.public.0)
                )
            })
            .collect()
    }

    fn file(network: &str, validators: &str) -> String {
        format!(
            "# test launch\nnetwork {network}\nowner liquidity {}\nowner treasury {}\nowner founder {}\nowner awards {}\nowner reserve {}\n{validators}",
            address(1),
            address(2),
            address(3),
            address(4),
            address(5),
        )
    }

    #[test]
    fn every_allowed_size_builds_with_the_exact_supply_including_the_largest() {
        for n in [4usize, 10, 100, 255, 256] {
            let spec = GenesisSpec::parse(&file("size-test", &keys(n))).unwrap();
            let summary = spec.summary().unwrap();
            assert_eq!(summary.validators, n, "{n} validators");
            assert_eq!(summary.fingerprints.len(), n);
            assert_eq!(summary.supply, LAUNCH_SUPPLY);
            // Every validator is distinct, so every fingerprint is.
            let mut seen = summary.fingerprints.clone();
            seen.sort();
            seen.dedup();
            assert_eq!(seen.len(), n);
        }
    }

    #[test]
    fn checks_still_run_on_a_full_set_of_256() {
        // With a `u8` count, 256 wraps to 0 and the duplicate check never ran.
        let mut text = keys(255);
        let first = text
            .lines()
            .next()
            .unwrap()
            .replace("validator 0", "validator 255");
        text.push_str(&first);
        text.push('\n');
        let err = GenesisSpec::parse(&file("size-test", &text)).unwrap_err();
        assert!(err.contains("share a signing key"), "{err}");
    }

    #[test]
    fn two_validators_may_not_share_a_transport_key() {
        let a = keys(4);
        let mut lines: Vec<String> = a.lines().map(str::to_string).collect();
        let kem_of = |l: &str| l.split("kem=").nth(1).unwrap().to_string();
        let shared = kem_of(&lines[0]);
        let head = lines[1].split("kem=").next().unwrap().to_string();
        lines[1] = format!("{head}kem={shared}");
        let err = GenesisSpec::parse(&file("size-test", &(lines.join("\n") + "\n"))).unwrap_err();
        assert!(err.contains("share a transport key"), "{err}");
    }

    #[test]
    fn fingerprints_are_short_stable_and_differ_by_key() {
        let a = key_fingerprint(&[1u8; 32]);
        assert_eq!(a, key_fingerprint(&[1u8; 32]));
        assert_ne!(a, key_fingerprint(&[2u8; 32]));
        assert_eq!(a.len(), 19, "four groups of four hex characters");
        assert_eq!(a.matches('-').count(), 3);
    }

    #[test]
    fn a_complete_file_builds_the_decided_launch() {
        let spec = GenesisSpec::parse(&file("qubit-test", &keys(4))).unwrap();
        let (state, block) = spec.build().unwrap();
        assert_eq!(state.total_supply(), Some(LAUNCH_SUPPLY));
        assert_eq!(block.header.protocol_version, STAKING_VERSION);
        // Applying the genesis block seats the four from block 1 on, and what
        // it leaves behind is exactly what the block commits to.
        let mut applied = state.clone();
        applied.apply_block(&block).unwrap();
        assert_eq!(applied.active_set_at(1).unwrap().members.len(), 4);
        assert_eq!(applied.state_root(), block.header.state_root);
    }

    #[test]
    fn the_same_file_gives_the_same_summary_and_another_does_not() {
        let v = keys(4);
        let a = GenesisSpec::parse(&file("qubit-test", &v))
            .unwrap()
            .summary()
            .unwrap();
        let b = GenesisSpec::parse(&file("qubit-test", &v))
            .unwrap()
            .summary()
            .unwrap();
        assert_eq!(a, b);
        let other_name = GenesisSpec::parse(&file("qubit-other", &v))
            .unwrap()
            .summary()
            .unwrap();
        assert_ne!(a.chain_id, other_name.chain_id);
        assert_ne!(a.block_hash, other_name.block_hash);
        let other_set = GenesisSpec::parse(&file("qubit-test", &keys(4)))
            .unwrap()
            .summary()
            .unwrap();
        assert_ne!(a.state_root, other_set.state_root);
        let _ = a.chain_id.encode(&mut Vec::new());
    }

    #[test]
    fn too_few_validators_are_refused() {
        let err = GenesisSpec::parse(&file("qubit-test", &keys(3))).unwrap_err();
        assert!(err.contains("4 to"), "{err}");
    }

    #[test]
    fn public_development_keys_and_accounts_are_refused() {
        let dev = {
            let set = ValidatorSetKeys::dev_derived();
            (0..4u8)
                .map(|i| {
                    format!(
                        "validator {i} dsa={} kem={}\n",
                        hex_of(set.dsa(i).0),
                        hex_of(set.kem(i).0)
                    )
                })
                .collect::<String>()
        };
        let err = GenesisSpec::parse(&file("qubit-test", &dev)).unwrap_err();
        assert!(err.contains("development key"), "{err}");

        let dev_account = dev_accounts()[0].0.to_hex();
        let text = file("qubit-test", &keys(4)).replace(&address(1), &dev_account);
        let err = GenesisSpec::parse(&text).unwrap_err();
        assert!(err.contains("development account"), "{err}");
    }

    #[test]
    fn mistakes_in_the_file_are_named() {
        let v = keys(4);
        for (text, needle) in [
            (file("Qubit_Test", &v), "network name"),
            (
                file("qubit-test", &v).replace("owner founder", "owner nobody"),
                "unknown owner",
            ),
            (
                file("qubit-test", &v).replace("owner reserve", "# owner reserve"),
                "missing `owner reserve`",
            ),
            (file("qubit-test", &v) + "bonus 1\n", "unknown directive"),
            (file("qubit-test", &v).replace(&address(3), "zz"), "64 hex"),
            (
                file("qubit-test", &v) + "owner founder " + &address(9) + "\n",
                "given twice",
            ),
            (
                file("qubit-test", &v).replace(&address(2), &"00".repeat(32)),
                "zero address",
            ),
        ] {
            let err = GenesisSpec::parse(&text).unwrap_err();
            assert!(err.contains(needle), "wanted `{needle}` in `{err}`");
        }
    }
}
