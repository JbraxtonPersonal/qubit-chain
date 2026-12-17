//! Consensus validator set: proposer selection and quorum.
//!
//! `ValidatorId` / `VALIDATOR_COUNT` are single-sourced in `qubit-core` and
//! re-exported here so consensus code (and its dependents) keep the
//! `qubit_consensus::validator::*` paths. The proposer/quorum logic is
//! consensus-specific and stays here.

pub use qubit_core::validator::{ValidatorId, VALIDATOR_COUNT};

/// Distinct validators that must be ahead of us before we skip to their round:
/// more than one third of the `validator_count` validators, so at least one of
/// them is honest. A single validator's word is never enough to move a node.
pub fn skip_threshold(validator_count: usize) -> usize {
    validator_count / 3 + 1
}

#[derive(Clone, Debug)]
pub struct ValidatorSet;

impl ValidatorSet {
    /// Round-robin proposer among `validator_count` validators:
    /// `(height + round) % validator_count`.
    pub fn proposer_among(validator_count: usize, height: u64, round: u32) -> ValidatorId {
        ((height + round as u64) % validator_count as u64) as ValidatorId
    }

    /// The proposer on the built-in four-validator development network.
    pub fn dev_proposer(height: u64, round: u32) -> ValidatorId {
        Self::proposer_among(VALIDATOR_COUNT, height, round)
    }

    pub fn all() -> [ValidatorId; VALIDATOR_COUNT] {
        [0, 1, 2, 3]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proposer_rotates_through_however_many_validators_there_are() {
        for n in [1usize, 4, 7, 100] {
            let seen: std::collections::HashSet<_> = (0..n as u64)
                .map(|h| ValidatorSet::proposer_among(n, h, 0))
                .collect();
            assert_eq!(seen.len(), n, "every validator proposes once per cycle");
            assert!(seen.iter().all(|id| (*id as usize) < n));
        }
        // Moving to the next round hands the turn to the next validator.
        assert_eq!(ValidatorSet::proposer_among(7, 3, 5), 1);
    }

    #[test]
    fn the_skip_threshold_is_more_than_a_third() {
        for (n, want) in [(4usize, 2usize), (7, 3), (10, 4), (100, 34)] {
            assert_eq!(skip_threshold(n), want);
            assert!(skip_threshold(n) * 3 > n);
        }
    }

    #[test]
    fn proposer_rotates() {
        assert_eq!(ValidatorSet::dev_proposer(0, 0), 0);
        assert_eq!(ValidatorSet::dev_proposer(0, 1), 1);
        assert_eq!(ValidatorSet::dev_proposer(3, 0), 3);
        assert_eq!(ValidatorSet::dev_proposer(3, 1), 0);
    }
}
