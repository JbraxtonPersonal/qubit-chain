//! Transaction fees: a base fee that follows demand and is burned, a tip that
//! goes to the block's proposer, and a flat minimum under the base fee.
//!
//! Every transaction costs the same flat amount of space, so the fee is per
//! transaction, not per byte or per unit of work. The base fee for a block is
//! fixed before the block is built, from how full the previous block was, so a
//! sender can see what it will pay and a proposer cannot change it.
//!
//! The flat minimum is the floor of the base fee. In empty times the base fee
//! sits on it, so it is a fixed price for a transaction and spam always costs
//! something; busy times lift the base fee above it.

use crate::account::Amount;
use crate::block::MAX_TRANSACTIONS_PER_BLOCK;
use crate::codec::{Decode, Encode};
use crate::error::CoreError;
use crate::minting::mul_div_floor;

/// The fee rules. Constants of the protocol: changing one means a new protocol
/// version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeParams {
    /// The flat minimum: the base fee never falls below this, in base units
    /// (18 decimals, so 10^18 is one coin).
    pub min_base_fee: Amount,
    /// The base fee moves by at most 1/this of itself per block. 8 means 12.5%.
    pub change_denominator: u64,
    /// Transactions per block that leave the base fee unchanged. Fuller blocks
    /// raise it, emptier ones lower it.
    pub target_txs: u64,
}

impl FeeParams {
    /// 0.001 coin as the flat minimum, 12.5% steps, and a target of half a
    /// full block.
    pub const MAINLINE: FeeParams = FeeParams {
        min_base_fee: 1_000_000_000_000_000,
        change_denominator: 8,
        target_txs: (MAX_TRANSACTIONS_PER_BLOCK / 2) as u64,
    };

    /// A tiny flat minimum for development networks, whose accounts hold small
    /// round numbers rather than 18-decimal coins.
    pub const DEV: FeeParams = FeeParams {
        min_base_fee: 10,
        ..Self::MAINLINE
    };

    /// No fee at all: the floor is zero, so the base fee stays at zero until
    /// blocks run over the target. For tests of other rules.
    pub const FREE: FeeParams = FeeParams {
        min_base_fee: 0,
        ..Self::MAINLINE
    };

    /// Whether the rules can run on these numbers at all.
    pub fn validate(&self) -> Result<(), CoreError> {
        let ok = self.change_denominator >= 1
            && self.target_txs >= 1
            && self.target_txs <= MAX_TRANSACTIONS_PER_BLOCK as u64;
        if ok {
            Ok(())
        } else {
            Err(CoreError::InvalidEncoding)
        }
    }

    /// The base fee for the block after one that held `txs` transactions.
    /// `None` only if the arithmetic overflows, which no real fee reaches.
    pub fn next_base_fee(&self, current: Amount, txs: usize) -> Option<Amount> {
        let target = u128::from(self.target_txs);
        let txs = txs as u128;
        let step_base = target.checked_mul(u128::from(self.change_denominator))?;
        let next = if txs > target {
            // At least 1, so a base fee of 0 can still start to rise.
            let delta = mul_div_floor(current, txs - target, step_base)?.max(1);
            current.checked_add(delta)?
        } else if txs < target {
            let delta = mul_div_floor(current, target - txs, step_base)?;
            current.saturating_sub(delta)
        } else {
            current
        };
        Some(next.max(self.min_base_fee))
    }
}

impl Default for FeeParams {
    fn default() -> Self {
        Self::MAINLINE
    }
}

impl Encode for FeeParams {
    fn encode(&self, out: &mut Vec<u8>) {
        self.min_base_fee.encode(out);
        self.change_denominator.encode(out);
        self.target_txs.encode(out);
    }
}

impl Decode for FeeParams {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (min_base_fee, mut off) = Amount::decode(buf)?;
        let (change_denominator, n) = u64::decode(&buf[off..])?;
        off += n;
        let (target_txs, n) = u64::decode(&buf[off..])?;
        off += n;
        let params = FeeParams {
            min_base_fee,
            change_denominator,
            target_txs,
        };
        params.validate()?;
        Ok((params, off))
    }
}

/// What one transaction pays, given the base fee in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charge {
    /// Destroyed.
    pub burned: Amount,
    /// Paid to the block's proposer.
    pub tip: Amount,
}

impl Charge {
    pub fn total(&self) -> Option<Amount> {
        self.burned.checked_add(self.tip)
    }
}

/// The sender names the most it will pay per transaction (`fee_cap`) and the
/// tip it offers on top of the base fee. The base fee is always paid; the tip is
/// paid in full unless that would pass the cap, in which case it is trimmed.
/// `None` if the cap does not even cover the base fee.
pub fn charge(base_fee: Amount, fee_cap: Amount, tip: Amount) -> Option<Charge> {
    let room = fee_cap.checked_sub(base_fee)?;
    Some(Charge {
        burned: base_fee,
        tip: tip.min(room),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: FeeParams = FeeParams {
        min_base_fee: 1_000,
        change_denominator: 8,
        target_txs: 100,
    };

    #[test]
    fn a_block_at_the_target_leaves_the_fee_alone() {
        assert_eq!(P.next_base_fee(8_000, 100), Some(8_000));
    }

    #[test]
    fn a_full_block_raises_the_fee_by_an_eighth_at_most() {
        // 200 transactions is a full block at twice the target.
        assert_eq!(P.next_base_fee(8_000, 200), Some(9_000));
        // Half a target over gives half the step.
        assert_eq!(P.next_base_fee(8_000, 150), Some(8_500));
    }

    #[test]
    fn an_empty_block_lowers_the_fee_but_never_below_the_flat_minimum() {
        assert_eq!(P.next_base_fee(8_000, 0), Some(7_000));
        assert_eq!(
            P.next_base_fee(1_100, 0),
            Some(1_000),
            "clamped at the floor"
        );
        assert_eq!(P.next_base_fee(1_000, 0), Some(1_000), "stays on the floor");
    }

    #[test]
    fn the_fee_can_climb_from_a_floor_of_zero() {
        let free = FeeParams {
            min_base_fee: 0,
            ..P
        };
        assert_eq!(free.next_base_fee(0, 0), Some(0));
        assert_eq!(
            free.next_base_fee(0, 101),
            Some(1),
            "a step of at least one"
        );
    }

    #[test]
    fn the_fee_never_overflows_into_a_wrong_answer() {
        assert_eq!(P.next_base_fee(Amount::MAX, 200), None);
    }

    #[test]
    fn the_base_fee_is_burned_and_the_tip_trimmed_to_the_cap() {
        assert_eq!(
            charge(100, 150, 30),
            Some(Charge {
                burned: 100,
                tip: 30
            })
        );
        assert_eq!(
            charge(100, 120, 30),
            Some(Charge {
                burned: 100,
                tip: 20
            }),
            "the cap limits the tip"
        );
        assert_eq!(
            charge(100, 100, 30),
            Some(Charge {
                burned: 100,
                tip: 0
            })
        );
        assert_eq!(charge(100, 99, 0), None, "the cap must cover the base fee");
    }

    #[test]
    fn numbers_the_rules_cannot_run_on_are_refused() {
        for p in [
            FeeParams {
                change_denominator: 0,
                ..P
            },
            FeeParams { target_txs: 0, ..P },
            FeeParams {
                target_txs: MAX_TRANSACTIONS_PER_BLOCK as u64 + 1,
                ..P
            },
        ] {
            let mut buf = Vec::new();
            p.encode(&mut buf);
            assert!(FeeParams::decode(&buf).is_err());
        }
        let mut buf = Vec::new();
        P.encode(&mut buf);
        assert_eq!(FeeParams::decode(&buf).unwrap(), (P, buf.len()));
    }
}
