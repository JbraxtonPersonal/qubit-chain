//! Minimal validator bond/stake model (dev/testnet only).
//!
//! This is intentionally small: Phase 1 slashing requires something to
//! "slash" and something to decide whether a validator is still active.
//! Real staking economics are out of scope until Phase 4 tokenomics.

use crate::account::Amount;

/// Size of the built-in development network.
pub const VALIDATOR_COUNT: usize = 4;
/// Most validators a chain can have; ids are one byte.
pub const MAX_VALIDATORS: usize = 256;
pub type ValidatorId = u8;

/// Dev/testnet placeholder bond amount.
///
/// IMPORTANT: test-only placeholder. Do not treat as tokenomics input.
pub const DEV_TESTNET_BOND_AMOUNT: Amount = 100_000;

/// Placeholder minimum active stake threshold.
///
/// Reasoning: choose `50%` of the (test-only) dev bond so that:
/// - downtime slashing can be non-lethal (a few misses don't instantly
///   deactivate a validator), and
/// - repeated downtime eventually deactivates a validator by reducing bond
///   below a concrete threshold.
///
/// IMPORTANT: test-only placeholder pending real tokenomics review.
pub const DEV_TESTNET_MIN_ACTIVE_STAKE: Amount = DEV_TESTNET_BOND_AMOUNT / 2;

/// Placeholder slashing severity for equivocation.
///
/// Equivocation is a deliberate safety violation, so we use a stronger
/// placeholder: `100%` of the bonded stake (full slash).
///
/// IMPORTANT: test-only placeholder pending real tokenomics review.
pub const DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS: u64 = 10_000; // 100%

/// Placeholder slashing severity for extended downtime.
///
/// Downtime can be an honest outage, so use a lighter placeholder: `25%` of
/// the bonded stake each time the downtime threshold is reached.
///
/// IMPORTANT: test-only placeholder pending real tokenomics review.
pub const DEV_TESTNET_SLASH_DOWNTIME_PCT_BPS: u64 = 2_500; // 25%

/// Consecutive finalized blocks without a precommit participation bit set
/// before downtime slashing is applied (dev/testnet placeholder).
pub const DEV_DOWNTIME_WINDOW_BLOCKS: u32 = 5;

/// Trait-free stake helper.
pub fn is_valid_validator(id: ValidatorId) -> bool {
    (id as usize) < VALIDATOR_COUNT
}

/// Minimum distinct precommits a commit certificate must contain for a block to
/// be valid: ceil(2/3 * N). This is the same supermajority floor consensus uses
/// to finalize, so it holds for every legitimately finalized block.
///
/// IMPORTANT: placeholder pending governance/tokenomics review.
pub fn min_active_validator_floor(total_validators: usize) -> usize {
    (2 * total_validators).div_ceil(3)
}
