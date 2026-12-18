//! How many new coins an epoch mints.
//!
//! The yearly issuance rate depends on how much of the supply is bonded as
//! voting stake compared with a target. At or above the target the rate sits
//! at its floor, with nothing bonded it sits at its ceiling, and in between it
//! moves along a straight line. The target itself rises on a fixed ramp, so the
//! chain asks for more of the supply to be staked as it matures.
//!
//! Everything here is whole-number arithmetic on `u128`, with no floats, so
//! every node computes the same coins. The functions are pure: the state
//! machine decides who is paid, this module decides how much.

use crate::account::Amount;
use crate::codec::{Decode, Encode};
use crate::error::CoreError;

const BPS: u128 = 10_000;
/// Rates are carried in parts per billion so a straight line between 3% and
/// 5% does not lose precision to whole basis points.
const PPB: u128 = 1_000_000_000;
const PPB_PER_BPS: u128 = PPB / BPS;

/// The issuance rules. Constants of the protocol: changing one means a new
/// protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintParams {
    /// Yearly issuance at or above the target bonded share, in basis points.
    pub issuance_min_bps: u64,
    /// Yearly issuance with nothing bonded, in basis points.
    pub issuance_max_bps: u64,
    /// Blocks in a year. Block time is a placeholder until it is measured on a
    /// real network, so this number follows the intended 6 second block.
    pub blocks_per_year: u64,
    /// Target bonded share of supply at height 0, in basis points.
    pub target_start_bps: u64,
    /// The target never rises above this share, in basis points.
    pub target_end_bps: u64,
    /// How far the target rises each year, in basis points of supply.
    pub target_ramp_bps_per_year: u64,
}

impl MintParams {
    /// 3% to 5% a year, target 40% of supply rising 5 points a year to 60%.
    pub const MAINLINE: MintParams = MintParams {
        issuance_min_bps: 300,
        issuance_max_bps: 500,
        blocks_per_year: 365 * 24 * 60 * 10,
        target_start_bps: 4_000,
        target_end_bps: 6_000,
        target_ramp_bps_per_year: 500,
    };

    /// Whether the rules can run on these numbers at all. A zero target would
    /// divide by zero, a rate above 100% could not be paid.
    pub fn validate(&self) -> Result<(), CoreError> {
        let ok = self.issuance_min_bps <= self.issuance_max_bps
            && self.issuance_max_bps <= 10_000
            && self.blocks_per_year >= 1
            && self.target_start_bps >= 1
            && self.target_start_bps <= self.target_end_bps
            && self.target_end_bps <= 10_000;
        if ok {
            Ok(())
        } else {
            Err(CoreError::InvalidEncoding)
        }
    }

    /// The bonded share of supply the chain asks for at `height`, in basis
    /// points: it starts at `target_start_bps` and climbs by the ramp until it
    /// reaches `target_end_bps`.
    pub fn target_bps(&self, height: u64) -> u64 {
        let climbed = u128::from(self.target_ramp_bps_per_year) * u128::from(height)
            / u128::from(self.blocks_per_year);
        let target = u128::from(self.target_start_bps).saturating_add(climbed);
        target.min(u128::from(self.target_end_bps)) as u64
    }

    /// Yearly issuance in parts per billion of supply, given how much voting
    /// stake is bonded out of the supply that could vote (`eligible`). Never
    /// outside the floor and the ceiling.
    pub fn issuance_ppb(&self, bonded: Amount, eligible: Amount, height: u64) -> u128 {
        let min = u128::from(self.issuance_min_bps) * PPB_PER_BPS;
        let max = u128::from(self.issuance_max_bps) * PPB_PER_BPS;
        let target = u128::from(self.target_bps(height));
        // bonded / eligible >= target / 10_000, written without dividing.
        if eligible == 0 || bonded.saturating_mul(BPS) >= eligible.saturating_mul(target) {
            return if eligible == 0 { max } else { min };
        }
        // Below the target the rate falls from the ceiling in proportion to
        // how much of the target is met: max - (max - min) * bonded / (eligible * target).
        let drop = mul_div_floor(
            (max - min) as Amount,
            bonded.saturating_mul(BPS),
            eligible.saturating_mul(target),
        )
        .unwrap_or(max - min);
        max - drop.min(max - min)
    }

    /// Coins minted for one epoch of `epoch_blocks` blocks. Rounds down.
    ///
    /// `bonded` is the voting stake that was paid for the epoch and `eligible`
    /// is the supply that could have voted: everything except coins still
    /// locked in non-voting grants. The rate follows `bonded / eligible`,
    /// because that ratio says how much of the voting-capable supply secures the
    /// chain. The yearly amount is the rate times the whole `supply`, so the
    /// coins created are a share of everything that exists.
    pub fn epoch_mint(
        &self,
        bonded: Amount,
        eligible: Amount,
        supply: Amount,
        height: u64,
        epoch_blocks: u64,
    ) -> Option<Amount> {
        let rate = self.issuance_ppb(bonded, eligible, height);
        let per_year = mul_div_floor(supply, rate, PPB)?;
        mul_div_floor(
            per_year,
            u128::from(epoch_blocks),
            u128::from(self.blocks_per_year),
        )
    }
}

impl Default for MintParams {
    fn default() -> Self {
        Self::MAINLINE
    }
}

impl Encode for MintParams {
    fn encode(&self, out: &mut Vec<u8>) {
        self.issuance_min_bps.encode(out);
        self.issuance_max_bps.encode(out);
        self.blocks_per_year.encode(out);
        self.target_start_bps.encode(out);
        self.target_end_bps.encode(out);
        self.target_ramp_bps_per_year.encode(out);
    }
}

impl Decode for MintParams {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let mut off = 0;
        let mut next = || -> Result<u64, CoreError> {
            let (v, n) = u64::decode(&buf[off..])?;
            off += n;
            Ok(v)
        };
        let params = MintParams {
            issuance_min_bps: next()?,
            issuance_max_bps: next()?,
            blocks_per_year: next()?,
            target_start_bps: next()?,
            target_end_bps: next()?,
            target_ramp_bps_per_year: next()?,
        };
        params.validate()?;
        Ok((params, off))
    }
}

/// `floor(a * b / c)` without overflowing in the middle. `None` if `c` is zero
/// or the result does not fit.
///
/// The product of two 128-bit numbers can need 256 bits, so it is built one bit
/// of `b` at a time, keeping the running value as `q * c + r` with `r < c`.
pub fn mul_div_floor(a: u128, b: u128, c: u128) -> Option<u128> {
    if c == 0 {
        return None;
    }
    let (a_q, a_r) = (a / c, a % c);
    // a * b = a_q * c * b + a_r * b, and the first term is already whole.
    let whole = a_q.checked_mul(b)?;
    let (mut q, mut r) = (0u128, 0u128);
    for bit in (0..128).rev() {
        // Double the running value.
        q = q.checked_mul(2)?;
        r = r.checked_mul(2)?;
        if r >= c {
            r -= c;
            q = q.checked_add(1)?;
        }
        if (b >> bit) & 1 == 1 {
            r = r.checked_add(a_r)?;
            if r >= c {
                r -= c;
                q = q.checked_add(1)?;
            }
        }
    }
    whole.checked_add(q)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: MintParams = MintParams::MAINLINE;
    const SUPPLY: Amount = 1_000_000_000 * 1_000_000_000_000_000_000;

    #[test]
    fn mul_div_matches_plain_arithmetic_where_that_fits() {
        assert_eq!(mul_div_floor(10, 3, 4), Some(7));
        assert_eq!(mul_div_floor(0, 99, 7), Some(0));
        assert_eq!(mul_div_floor(7, 7, 0), None);
    }

    #[test]
    fn mul_div_survives_products_beyond_128_bits() {
        // (2^100 * 2^100) / 2^100 would overflow if multiplied first.
        let big = 1u128 << 100;
        assert_eq!(mul_div_floor(big, big, big), Some(big));
        assert_eq!(
            mul_div_floor(u128::MAX, u128::MAX, u128::MAX),
            Some(u128::MAX)
        );
        // A result that cannot fit is refused, not wrapped.
        assert_eq!(mul_div_floor(u128::MAX, 2, 1), None);
    }

    #[test]
    fn the_rate_is_at_its_ceiling_with_nothing_bonded_and_its_floor_at_target() {
        let ppb = |bps: u64| u128::from(bps) * PPB_PER_BPS;
        assert_eq!(P.issuance_ppb(0, SUPPLY, 0), ppb(500));
        let at_target = SUPPLY / 10_000 * P.target_bps(0) as u128;
        assert_eq!(P.issuance_ppb(at_target, SUPPLY, 0), ppb(300));
        assert_eq!(P.issuance_ppb(SUPPLY, SUPPLY, 0), ppb(300), "above target");
    }

    #[test]
    fn halfway_to_the_target_the_rate_is_halfway_between() {
        let half = SUPPLY / 10_000 * (P.target_bps(0) as u128) / 2;
        assert_eq!(
            P.issuance_ppb(half, SUPPLY, 0),
            u128::from(400u64) * PPB_PER_BPS
        );
    }

    #[test]
    fn the_target_rises_five_points_a_year_and_stops_at_sixty_percent() {
        assert_eq!(P.target_bps(0), 4_000);
        assert_eq!(P.target_bps(P.blocks_per_year), 4_500);
        assert_eq!(P.target_bps(2 * P.blocks_per_year), 5_000);
        assert_eq!(P.target_bps(4 * P.blocks_per_year), 6_000);
        assert_eq!(P.target_bps(40 * P.blocks_per_year), 6_000);
        assert_eq!(P.target_bps(u64::MAX), 6_000, "no overflow at the extreme");
    }

    #[test]
    fn a_year_of_epochs_mints_the_yearly_rate_of_supply() {
        let epoch = 1_000u64;
        let one = P.epoch_mint(0, SUPPLY, SUPPLY, 0, epoch).unwrap();
        let epochs = P.blocks_per_year / epoch;
        let year = one * u128::from(epochs);
        let five_percent = SUPPLY / 20;
        // Rounding down per epoch loses at most a few base units per epoch.
        assert!(year <= five_percent);
        assert!(five_percent - year < u128::from(epochs) * 2, "{year}");
    }

    #[test]
    fn the_rate_follows_the_supply_that_can_vote_and_the_amount_follows_all_of_it() {
        // 100 bonded of 1,000 (scaled up so rounding does not hide anything).
        // If only 120 of the 1,000 coins could vote, the bonded share is above
        // the target and the rate is at its floor. If all 1,000 counted, 10%
        // bonded is well under the target and the rate is higher.
        let unit = 1_000_000_000_000_000u128;
        let (bonded, capable_supply, supply) = (100 * unit, 120 * unit, 1_000 * unit);
        let epoch = 1_000u64;
        let capable = P
            .epoch_mint(bonded, capable_supply, supply, 0, epoch)
            .unwrap();
        let whole = P.epoch_mint(bonded, supply, supply, 0, epoch).unwrap();
        assert!(capable < whole, "{capable} should be under {whole}");
        // At the floor the yearly amount is 3% of the whole supply, however
        // few of the coins could vote.
        let year = capable * u128::from(P.blocks_per_year / epoch);
        let three_percent = supply * 3 / 100;
        assert!(
            year <= three_percent && three_percent - year < 10_000,
            "{year}"
        );
    }

    #[test]
    fn an_empty_chain_mints_nothing() {
        assert_eq!(P.epoch_mint(0, 0, 0, 0, 1_000), Some(0));
    }

    #[test]
    fn numbers_the_rules_cannot_run_on_are_refused() {
        let bad = [
            MintParams {
                issuance_min_bps: 600,
                ..P
            },
            MintParams {
                issuance_max_bps: 10_001,
                ..P
            },
            MintParams {
                blocks_per_year: 0,
                ..P
            },
            MintParams {
                target_start_bps: 0,
                ..P
            },
            MintParams {
                target_start_bps: 7_000,
                ..P
            },
            MintParams {
                target_end_bps: 10_001,
                ..P
            },
        ];
        for p in bad {
            assert!(p.validate().is_err(), "{p:?}");
            let mut buf = Vec::new();
            p.encode(&mut buf);
            assert!(MintParams::decode(&buf).is_err());
        }
        let mut buf = Vec::new();
        P.encode(&mut buf);
        assert_eq!(MintParams::decode(&buf).unwrap(), (P, buf.len()));
    }
}
