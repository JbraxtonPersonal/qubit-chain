//! Locked allocations that unlock on a schedule.
//!
//! A [`Grant`] holds coins that exist from genesis but cannot be spent yet.
//! Each block the part that has unlocked since the last one moves to the
//! owner's balance on its own, so there is nothing to claim and nothing for a
//! key to forget to do. The schedule is written into the genesis state, so
//! anyone can read it and check it.
//!
//! Until they unlock, the coins can earn staking rewards without voting, if the
//! grant says so: that is how the founder's, the treasury's and the reserve's
//! coins take part in issuance without having any say in consensus.

use crate::account::{Address, Amount};
use crate::codec::{checked_list_len, Decode, Encode};
use crate::error::CoreError;
use crate::minting::mul_div_floor;

/// One locked allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Who receives the coins as they unlock, and any rewards they earn.
    pub owner: Address,
    /// Every coin in the grant, unlocked or not.
    pub total: Amount,
    /// Part of the total that unlocks at `start_height` all at once.
    pub unlocked_at_start: Amount,
    /// First block at which anything unlocks.
    pub start_height: u64,
    /// Blocks over which the rest unlocks evenly, ending at
    /// `start_height + duration_blocks`.
    pub duration_blocks: u64,
    /// Whether the locked coins earn the same staking rewards as bonded stake,
    /// without any voting weight.
    pub earns_rewards: bool,
    /// How much has already moved to the owner's balance.
    pub released: Amount,
}

impl Grant {
    /// A grant that has not released anything yet.
    pub fn new(
        owner: Address,
        total: Amount,
        unlocked_at_start: Amount,
        start_height: u64,
        duration_blocks: u64,
        earns_rewards: bool,
    ) -> Self {
        Grant {
            owner,
            total,
            unlocked_at_start,
            start_height,
            duration_blocks,
            earns_rewards,
            released: 0,
        }
    }

    /// Whether the numbers make sense.
    pub fn validate(&self) -> Result<(), CoreError> {
        let ok = self.unlocked_at_start <= self.total
            && self.released <= self.total
            && self.duration_blocks >= 1;
        if ok {
            Ok(())
        } else {
            Err(CoreError::InvalidEncoding)
        }
    }

    /// Coins unlocked by `height` in all, released or not.
    pub fn unlocked_by(&self, height: u64) -> Amount {
        if height < self.start_height {
            return 0;
        }
        let elapsed = (height - self.start_height).min(self.duration_blocks);
        let spread = self.total - self.unlocked_at_start;
        // `spread` and the two block counts are all in range, so this cannot
        // fail; a grant that somehow does would unlock nothing rather than
        // more than it holds.
        let linear = mul_div_floor(
            spread,
            u128::from(elapsed),
            u128::from(self.duration_blocks),
        )
        .unwrap_or(0);
        self.unlocked_at_start + linear
    }

    /// Coins that unlock at `height` and have not been released yet.
    pub fn releasable_at(&self, height: u64) -> Amount {
        self.unlocked_by(height).saturating_sub(self.released)
    }

    /// Coins still locked.
    pub fn locked(&self) -> Amount {
        self.total - self.released
    }
}

impl Encode for Grant {
    fn encode(&self, out: &mut Vec<u8>) {
        self.owner.0.encode(out);
        self.total.encode(out);
        self.unlocked_at_start.encode(out);
        self.start_height.encode(out);
        self.duration_blocks.encode(out);
        u8::from(self.earns_rewards).encode(out);
        self.released.encode(out);
    }
}

impl Decode for Grant {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (owner, mut off) = <[u8; 32]>::decode(buf)?;
        let (total, n) = Amount::decode(&buf[off..])?;
        off += n;
        let (unlocked_at_start, n) = Amount::decode(&buf[off..])?;
        off += n;
        let (start_height, n) = u64::decode(&buf[off..])?;
        off += n;
        let (duration_blocks, n) = u64::decode(&buf[off..])?;
        off += n;
        let (earns, n) = u8::decode(&buf[off..])?;
        off += n;
        let (released, n) = Amount::decode(&buf[off..])?;
        off += n;
        if earns > 1 {
            return Err(CoreError::InvalidEncoding);
        }
        let grant = Grant {
            owner: Address(owner),
            total,
            unlocked_at_start,
            start_height,
            duration_blocks,
            earns_rewards: earns == 1,
            released,
        };
        grant.validate()?;
        Ok((grant, off))
    }
}

/// A lock on part of a validator's stake that unlocks on a schedule. Unlike a
/// [`Grant`], the coins are bonded from the start: they count toward voting
/// weight, can be slashed, and earn as any stake does. What the lock stops is
/// withdrawing them before they unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeVest {
    /// Coins under the lock when it began.
    pub total: Amount,
    pub start_height: u64,
    /// Blocks over which the lock lifts evenly, from `start_height`.
    pub duration_blocks: u64,
}

impl StakeVest {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.duration_blocks >= 1 {
            Ok(())
        } else {
            Err(CoreError::InvalidEncoding)
        }
    }

    /// Coins still locked at `height`.
    pub fn locked_at(&self, height: u64) -> Amount {
        let elapsed = height
            .saturating_sub(self.start_height)
            .min(self.duration_blocks);
        let unlocked = mul_div_floor(
            self.total,
            u128::from(elapsed),
            u128::from(self.duration_blocks),
        )
        .unwrap_or(0);
        self.total - unlocked
    }
}

impl Encode for StakeVest {
    fn encode(&self, out: &mut Vec<u8>) {
        self.total.encode(out);
        self.start_height.encode(out);
        self.duration_blocks.encode(out);
    }
}

impl Decode for StakeVest {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (total, mut off) = Amount::decode(buf)?;
        let (start_height, n) = u64::decode(&buf[off..])?;
        off += n;
        let (duration_blocks, n) = u64::decode(&buf[off..])?;
        off += n;
        let vest = StakeVest {
            total,
            start_height,
            duration_blocks,
        };
        vest.validate()?;
        Ok((vest, off))
    }
}

/// A validator that starts with locked stake.
#[derive(Clone, Copy, Debug)]
pub struct LockedValidator {
    pub key: crate::registry::ValidatorKey,
    pub kem_key: [u8; qubit_crypto::KEM_PUBKEY_LEN],
    pub amount: Amount,
    pub vest: StakeVest,
}

/// Encode a list of grants with its length.
pub fn encode_grants(grants: &[Grant], out: &mut Vec<u8>) {
    (grants.len() as u32).encode(out);
    for g in grants {
        g.encode(out);
    }
}

/// Decode a list written by [`encode_grants`].
pub fn decode_grants(buf: &[u8]) -> Result<(Vec<Grant>, usize), CoreError> {
    let (count, mut off) = u32::decode(buf)?;
    let (len, capacity) = checked_list_len(count, buf.len() - off)?;
    let mut grants = Vec::with_capacity(capacity);
    for _ in 0..len {
        let (g, n) = Grant::decode(&buf[off..])?;
        off += n;
        grants.push(g);
    }
    Ok((grants, off))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Address = Address([3u8; 32]);

    fn linear() -> Grant {
        Grant::new(OWNER, 1_000, 0, 100, 400, false)
    }

    #[test]
    fn nothing_unlocks_before_the_start() {
        assert_eq!(linear().unlocked_by(99), 0);
        assert_eq!(
            linear().unlocked_by(100),
            0,
            "the start itself adds nothing without an opening tranche"
        );
    }

    #[test]
    fn it_unlocks_evenly_and_ends_exactly_at_the_total() {
        let g = linear();
        assert_eq!(g.unlocked_by(200), 250);
        assert_eq!(g.unlocked_by(300), 500);
        assert_eq!(g.unlocked_by(500), 1_000);
        assert_eq!(g.unlocked_by(u64::MAX), 1_000, "never more than the total");
    }

    #[test]
    fn an_opening_tranche_is_available_at_the_start() {
        let g = Grant::new(OWNER, 1_000, 50, 100, 400, false);
        assert_eq!(g.unlocked_by(99), 0);
        assert_eq!(g.unlocked_by(100), 50);
        assert_eq!(g.unlocked_by(500), 1_000);
        // 5% opening, the rest evenly: halfway through the rest is 50 + 475.
        assert_eq!(g.unlocked_by(300), 50 + 475);
    }

    #[test]
    fn what_is_released_is_not_released_twice() {
        let mut g = linear();
        assert_eq!(g.releasable_at(300), 500);
        g.released = 500;
        assert_eq!(g.releasable_at(300), 0);
        assert_eq!(g.releasable_at(500), 500);
        assert_eq!(g.locked(), 500);
    }

    #[test]
    fn rounding_never_unlocks_more_than_the_schedule() {
        let g = Grant::new(OWNER, 10, 0, 0, 3, false);
        let steps: Vec<_> = (0..=3).map(|h| g.unlocked_by(h)).collect();
        assert_eq!(steps, vec![0, 3, 6, 10]);
    }

    #[test]
    fn huge_grants_do_not_overflow() {
        let g = Grant::new(
            OWNER,
            1_000_000_000 * 10u128.pow(18),
            0,
            0,
            4 * 5_256_000,
            true,
        );
        assert_eq!(g.unlocked_by(4 * 5_256_000), g.total);
        assert!(g.unlocked_by(1_000_000) < g.total);
    }

    #[test]
    fn a_stake_lock_lifts_evenly() {
        let v = StakeVest {
            total: 1_000,
            start_height: 100,
            duration_blocks: 400,
        };
        assert_eq!(v.locked_at(0), 1_000);
        assert_eq!(v.locked_at(100), 1_000);
        assert_eq!(v.locked_at(300), 500);
        assert_eq!(v.locked_at(500), 0);
        assert_eq!(v.locked_at(u64::MAX), 0);
    }

    #[test]
    fn grants_round_trip_and_bad_ones_are_refused() {
        let g = Grant::new(OWNER, 1_000, 50, 100, 400, true);
        let mut buf = Vec::new();
        encode_grants(&[g, linear()], &mut buf);
        let (back, used) = decode_grants(&buf).unwrap();
        assert_eq!(back, vec![g, linear()]);
        assert_eq!(used, buf.len());

        for bad in [
            Grant::new(OWNER, 10, 11, 0, 5, false),
            Grant::new(OWNER, 10, 0, 0, 0, false),
            Grant {
                released: 11,
                ..Grant::new(OWNER, 10, 0, 0, 5, false)
            },
        ] {
            let mut buf = Vec::new();
            bad.encode(&mut buf);
            assert!(Grant::decode(&buf).is_err(), "{bad:?}");
        }
    }
}
