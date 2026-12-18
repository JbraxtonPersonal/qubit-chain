//! Slash events read from finalized blocks (pure, no I/O).
//!
//! The engine applies slashing inside `apply_block` and emits no event for it,
//! so the observability layer reconstructs them. Under staking an equivocation
//! slash happens exactly when a finalized block carries evidence against a key:
//! the registry entry for that key loses a fixed share of what it has locked
//! and is banned. So an event is one piece of evidence in one finalized block,
//! and it is cross-checked against the registry after the block: the key must
//! now be banned. When it is not, the event is reported with `consistent =
//! false`, which means this layer and the slashing rules disagree and someone
//! should look.
//!
//! Validators are named by the first bytes of their public key, not by seat:
//! a seat number only means something inside one epoch, and the people reading
//! logs and dashboards need a name that stays the same across epochs.
//!
//! Before staking there is no registry. Equivocation then zeroes the fixed
//! validator's bond, and that is what an event says. Downtime slashing on that
//! older path is no longer reported: under staking downtime is counted, not
//! punished.

use qubit_core::registry::{Registry, ValidatorKey};
use qubit_core::{Amount, DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS};

/// How a validator is named in logs, metrics and the status RPC.
pub type ShortKey = [u8; 8];

pub fn short_key(key: &ValidatorKey) -> ShortKey {
    let mut out = [0u8; 8];
    out.copy_from_slice(&key[..8]);
    out
}

pub fn short_hex(key: &ShortKey) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// An equivocation slash, as seen in one finalized block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashEvent {
    pub height: u64,
    pub validator: ShortKey,
    /// Share of the locked stake taken, in basis points.
    pub slash_bps: u64,
    /// What the validator still has locked after the block.
    pub remaining: Amount,
    /// Whether the registry agrees: the key is banned after the block.
    /// `false` means a bug to look into, never to ignore.
    pub consistent: bool,
}

/// Rolling summary exposed via the status endpoint and metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlashSummary {
    pub count: u64,
    pub most_recent: Option<SlashEvent>,
}

/// The slash events in one finalized block.
///
/// `registry` is the registry after the block, or `None` before staking.
/// `slash_bps` is the chain's equivocation slash share under staking.
pub fn events_in_block(
    height: u64,
    evidence_signers: &[ValidatorKey],
    registry: Option<&Registry>,
    slash_bps: u64,
) -> Vec<SlashEvent> {
    let mut seen: Vec<&ValidatorKey> = Vec::new();
    let mut events = Vec::new();
    for signer in evidence_signers {
        // Several pieces of evidence against one key slash it once.
        if seen.contains(&signer) {
            continue;
        }
        seen.push(signer);
        let event = match registry.and_then(|r| r.get(signer)) {
            Some(entry) => SlashEvent {
                height,
                validator: short_key(signer),
                slash_bps,
                remaining: entry.locked().unwrap_or(Amount::MAX),
                consistent: entry.banned,
            },
            None if registry.is_none() => SlashEvent {
                height,
                validator: short_key(signer),
                slash_bps: DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS,
                remaining: 0,
                consistent: true,
            },
            // Staking is on and the registry has never heard of this key:
            // evidence against it should have been refused.
            None => SlashEvent {
                height,
                validator: short_key(signer),
                slash_bps,
                remaining: 0,
                consistent: false,
            },
        };
        events.push(event);
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_crypto::KEM_PUBKEY_LEN;

    fn key(n: u8) -> ValidatorKey {
        [n; qubit_crypto::DSA_PUBKEY_LEN]
    }

    /// (key, bonded, banned): built through the same calls the chain uses.
    fn registry_with(entries: &[(u8, Amount, bool)]) -> Registry {
        let mut r = Registry::new();
        for &(n, bonded, banned) in entries {
            r.bond(&key(n), &[0; KEM_PUBKEY_LEN], bonded, 1).unwrap();
            if banned {
                r.ban(&key(n)).unwrap();
            }
        }
        r
    }

    #[test]
    fn no_evidence_means_no_event() {
        let r = registry_with(&[(1, 100, false)]);
        assert!(events_in_block(5, &[], Some(&r), 500).is_empty());
    }

    #[test]
    fn evidence_against_a_banned_key_is_a_consistent_event() {
        let r = registry_with(&[(1, 95, true), (2, 100, false)]);
        let ev = events_in_block(7, &[key(1)], Some(&r), 500);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].validator, short_key(&key(1)));
        assert_eq!(ev[0].slash_bps, 500);
        assert_eq!(ev[0].remaining, 95);
        assert!(ev[0].consistent);
    }

    #[test]
    fn evidence_against_a_key_that_is_not_banned_is_flagged() {
        let r = registry_with(&[(1, 100, false)]);
        let ev = events_in_block(7, &[key(1)], Some(&r), 500);
        assert!(!ev[0].consistent, "the registry disagrees with the block");
    }

    #[test]
    fn evidence_against_an_unknown_key_under_staking_is_flagged() {
        let r = registry_with(&[(2, 100, false)]);
        let ev = events_in_block(7, &[key(9)], Some(&r), 500);
        assert!(!ev[0].consistent);
    }

    #[test]
    fn two_pieces_of_evidence_against_one_key_are_one_event() {
        let r = registry_with(&[(1, 95, true)]);
        assert_eq!(
            events_in_block(7, &[key(1), key(1)], Some(&r), 500).len(),
            1
        );
    }

    #[test]
    fn a_validator_outside_the_old_set_is_named_by_its_key() {
        // Seat numbers are not stable across epochs; the name is.
        let r = registry_with(&[(200, 90, true)]);
        let ev = events_in_block(9, &[key(200)], Some(&r), 500);
        assert_eq!(short_hex(&ev[0].validator), "c8".repeat(8));
    }

    #[test]
    fn before_staking_equivocation_is_a_full_slash() {
        let ev = events_in_block(3, &[key(4)], None, 500);
        assert_eq!(ev[0].slash_bps, DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS);
        assert!(ev[0].consistent);
    }
}
