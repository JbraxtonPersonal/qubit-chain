//! The launch allocation of the coin, written as locked grants.
//!
//! The shares are the decided ones: liquidity 40%, treasury 25%, strategic
//! 25% and founder 10% of one billion coins at 18 decimals. This module turns
//! them into the locked allocations that go into the genesis state, so the
//! schedule is part of the chain and anyone can check it.
//!
//! The 100M validator-program part of the strategic pool is not here: it is
//! stake that votes while it is still locked, so it lives in the validator
//! registry rather than in a grant.

use crate::account::{Address, Amount};
use crate::minting::MintParams;
use crate::vesting::{Grant, LockedValidator, StakeVest};

/// One coin in base units.
pub const COIN: Amount = 1_000_000_000_000_000_000;

/// The decided total supply at launch.
pub const LAUNCH_SUPPLY: Amount = 1_000_000_000 * COIN;

/// The decided shares, in coins.
pub const LIQUIDITY: Amount = 400_000_000 * COIN;
pub const TREASURY: Amount = 250_000_000 * COIN;
pub const FOUNDER: Amount = 100_000_000 * COIN;
/// The strategic pool and its three parts.
pub const STRATEGIC: Amount = 250_000_000 * COIN;
pub const VALIDATOR_PROGRAM: Amount = 100_000_000 * COIN;
pub const AWARDS: Amount = 75_000_000 * COIN;
pub const RESERVE: Amount = 75_000_000 * COIN;

/// Who receives each allocation as it unlocks.
#[derive(Clone, Copy, Debug)]
pub struct LaunchOwners {
    /// Receives the liquidity pool: trading pairs and market makers.
    pub liquidity: Address,
    /// The Foundation's treasury.
    pub treasury: Address,
    /// The founder.
    pub founder: Address,
    /// Pays the testnet and contributor awards.
    pub awards: Address,
    /// The reserve for later validators and contributors.
    pub reserve: Address,
}

/// The grants for the part of the launch allocation that is locked and does
/// not vote. `start_height` is when the schedules begin.
///
/// - Liquidity: 5% unlocks at the start, the rest evenly over 4 years. Earns
///   nothing, because it is meant to be traded, not held.
/// - Treasury: evenly over 4 years. The schedule is a placeholder until the
///   Foundation publishes its own. Earns rewards.
/// - Founder: evenly over 4 years, no cliff. Earns rewards.
/// - Awards: evenly over 2 years to the account that pays them out.
/// - Reserve: evenly over 4 years.
///
/// "Earns rewards" is the same rate as bonded stake, with no voting weight.
pub fn launch_grants(owners: &LaunchOwners, start_height: u64) -> Vec<Grant> {
    let year = MintParams::MAINLINE.blocks_per_year;
    vec![
        Grant::new(
            owners.liquidity,
            LIQUIDITY,
            LIQUIDITY / 20,
            start_height,
            4 * year,
            false,
        ),
        Grant::new(owners.treasury, TREASURY, 0, start_height, 4 * year, true),
        Grant::new(owners.founder, FOUNDER, 0, start_height, 4 * year, true),
        Grant::new(owners.awards, AWARDS, 0, start_height, 2 * year, false),
        Grant::new(owners.reserve, RESERVE, 0, start_height, 4 * year, false),
    ]
}

/// What the genesis validators start with, in total: 1M coins bonded and
/// voting from the first block, split evenly. Enough to start the chain, small
/// enough that nobody holds a controlling share on day one. More stake goes
/// in as validators join and as the founder bonds from the pool below.
pub const GENESIS_STAKE_TOTAL: Amount = 1_000_000 * COIN;

/// The least any genesis validator is seated with: the minimum bond at the
/// launch supply (0.001%, 10,000 coins). With many genesis validators the
/// total seed rises above `GENESIS_STAKE_TOTAL` so that every seat is
/// eligible.
pub const GENESIS_STAKE_FLOOR: Amount = LAUNCH_SUPPLY / 100_000;

/// A validator's opening stake. Ordinary bonded stake: it votes in full and
/// can be withdrawn through the normal unbonding period, with no extra lock.
#[derive(Clone, Copy, Debug)]
pub struct GenesisStake {
    pub key: crate::registry::ValidatorKey,
    pub kem_key: [u8; qubit_crypto::KEM_PUBKEY_LEN],
    pub amount: Amount,
}

/// The opening stakes: `GENESIS_STAKE_TOTAL` split evenly (never below the
/// floor), any leftover base units going to the first validator.
///
/// Panics on an empty list: a network with no validators cannot start.
pub fn launch_validators(
    validators: &[(
        crate::registry::ValidatorKey,
        [u8; qubit_crypto::KEM_PUBKEY_LEN],
    )],
) -> Vec<GenesisStake> {
    assert!(!validators.is_empty(), "a network needs validators");
    let count = validators.len() as Amount;
    let share = (GENESIS_STAKE_TOTAL / count).max(GENESIS_STAKE_FLOOR);
    let remainder = if share * count <= GENESIS_STAKE_TOTAL {
        GENESIS_STAKE_TOTAL - share * count
    } else {
        0
    };
    validators
        .iter()
        .enumerate()
        .map(|(i, (key, kem_key))| GenesisStake {
            key: *key,
            kem_key: *kem_key,
            amount: if i == 0 { share + remainder } else { share },
        })
        .collect()
}

/// The rest of the 100M validator program: everything not seated at genesis,
/// as ordinary coins in the founder's account from the first block. The
/// founder bonds them when and as much as they choose, or hands them to the
/// validators they recruit. Nothing here is locked, so the coins vote only
/// once they are bonded.
pub fn launch_pool_grant(owner: Address, seeded: Amount, start_height: u64) -> Grant {
    let pool = VALIDATOR_PROGRAM - seeded;
    // Everything opens at once; one block is the shortest schedule allowed.
    Grant::new(owner, pool, pool, start_height, 1, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owners() -> LaunchOwners {
        LaunchOwners {
            liquidity: Address([1u8; 32]),
            treasury: Address([2u8; 32]),
            founder: Address([3u8; 32]),
            awards: Address([4u8; 32]),
            reserve: Address([5u8; 32]),
        }
    }

    #[test]
    fn the_decided_shares_add_up_to_the_whole_supply() {
        assert_eq!(LIQUIDITY + TREASURY + STRATEGIC + FOUNDER, LAUNCH_SUPPLY);
        assert_eq!(VALIDATOR_PROGRAM + AWARDS + RESERVE, STRATEGIC);
        assert_eq!(LIQUIDITY * 100 / LAUNCH_SUPPLY, 40);
        assert_eq!(TREASURY * 100 / LAUNCH_SUPPLY, 25);
        assert_eq!(STRATEGIC * 100 / LAUNCH_SUPPLY, 25);
        assert_eq!(FOUNDER * 100 / LAUNCH_SUPPLY, 10);
    }

    #[test]
    fn the_grants_hold_everything_except_the_validator_program() {
        let grants = launch_grants(&owners(), 0);
        let locked: Amount = grants.iter().map(|g| g.total).sum();
        assert_eq!(locked + VALIDATOR_PROGRAM, LAUNCH_SUPPLY);
        for g in &grants {
            g.validate().unwrap();
        }
    }

    #[test]
    fn liquidity_opens_with_five_percent_and_the_founder_has_no_cliff() {
        let grants = launch_grants(&owners(), 100);
        let liquidity = &grants[0];
        assert_eq!(liquidity.unlocked_by(100), 20_000_000 * COIN);
        let founder = &grants[2];
        assert_eq!(founder.unlocked_by(100), 0);
        assert!(
            founder.unlocked_by(101) > 0,
            "unlocking starts at once, no cliff"
        );
    }

    #[test]
    fn four_years_unlock_everything_and_nothing_sooner() {
        let year = MintParams::MAINLINE.blocks_per_year;
        let grants = launch_grants(&owners(), 0);
        for (i, years) in [(0usize, 4u64), (1, 4), (2, 4), (3, 2), (4, 4)] {
            let g = &grants[i];
            assert_eq!(
                g.unlocked_by(years * year),
                g.total,
                "grant {i} ends on time"
            );
            assert!(
                g.unlocked_by(years * year - 1) < g.total,
                "grant {i} not sooner"
            );
        }
        // About a quarter of the founder's coins after a year.
        assert_eq!(grants[2].unlocked_by(year), FOUNDER / 4);
    }

    #[test]
    fn only_treasury_and_founder_coins_earn_while_locked() {
        let earns: Vec<_> = launch_grants(&owners(), 0)
            .iter()
            .map(|g| g.earns_rewards)
            .collect();
        assert_eq!(earns, vec![false, true, true, false, false]);
    }

    fn ten_validators() -> Vec<(
        [u8; qubit_crypto::DSA_PUBKEY_LEN],
        [u8; qubit_crypto::KEM_PUBKEY_LEN],
    )> {
        (1..=10u8)
            .map(|n| {
                (
                    [n; qubit_crypto::DSA_PUBKEY_LEN],
                    [n; qubit_crypto::KEM_PUBKEY_LEN],
                )
            })
            .collect()
    }

    #[test]
    fn the_opening_stakes_and_the_pool_add_up_to_the_validator_program() {
        for count in [1usize, 3, 7, 10] {
            let validators: Vec<_> = ten_validators().into_iter().take(count).collect();
            let stakes = launch_validators(&validators);
            let seeded: Amount = stakes.iter().map(|v| v.amount).sum();
            assert_eq!(seeded, GENESIS_STAKE_TOTAL, "{count} validators");
            let pool = launch_pool_grant(Address([3; 32]), seeded, 1);
            assert_eq!(pool.total + seeded, VALIDATOR_PROGRAM);
            pool.validate().unwrap();
        }
        let ten = launch_validators(&ten_validators());
        assert!(ten.iter().all(|v| v.amount == 100_000 * COIN));
    }

    #[test]
    fn with_many_validators_every_seat_still_meets_the_minimum_bond() {
        let many: Vec<_> = (0..200u8)
            .map(|n| {
                (
                    [n; qubit_crypto::DSA_PUBKEY_LEN],
                    [n; qubit_crypto::KEM_PUBKEY_LEN],
                )
            })
            .collect();
        let stakes = launch_validators(&many);
        assert!(stakes.iter().all(|v| v.amount >= GENESIS_STAKE_FLOOR));
        let seeded: Amount = stakes.iter().map(|v| v.amount).sum();
        assert!(seeded < VALIDATOR_PROGRAM);
    }

    /// The whole launch together: every coin accounted for, the first ten
    /// validators seated with equal power, and issuance flowing to the right
    /// places.
    #[test]
    fn the_launch_state_holds_exactly_the_decided_supply_and_runs() {
        use crate::protocol::{ProtocolSchedule, STAKING_VERSION};
        use crate::validator_set::ValidatorSetKeys;
        use crate::StateMachine;

        let validators = ten_validators();
        let stakes = launch_validators(&validators);
        let seeded: Amount = stakes.iter().map(|v| v.amount).sum();
        let mut grants = launch_grants(&owners(), 1);
        grants.push(launch_pool_grant(owners().founder, seeded, 1));
        let mut state = StateMachine::new(ValidatorSetKeys::dev_derived())
            .with_protocol_schedule(ProtocolSchedule::new(vec![(0, STAKING_VERSION)]).unwrap())
            .with_grants(grants)
            .unwrap()
            .with_genesis_stakes(&stakes)
            .unwrap();
        assert_eq!(state.total_supply(), Some(LAUNCH_SUPPLY));

        let epoch = state.staking_params().epoch_blocks;
        state.settle_staking_for_test(epoch, STAKING_VERSION);
        let set = state.active_sets().last().unwrap();
        assert_eq!(set.members.len(), 10);
        assert!(set.members.iter().all(|m| m.power == 100_000 * COIN));

        state.settle_staking_for_test(2 * epoch, STAKING_VERSION);
        let balance = |a: Address| state.account(&a).map_or(0, |acc| acc.balance);
        assert!(
            balance(owners().founder) > 0,
            "the founder's locked coins earn"
        );
        assert!(balance(owners().treasury) > 0, "so do the treasury's");
        assert!(
            balance(owners().liquidity) >= LIQUIDITY / 20,
            "the opening tranche is out"
        );
        assert!(
            state.total_supply().unwrap() > LAUNCH_SUPPLY,
            "issuance minted coins"
        );
        // The founder's locked 100M against the treasury's 250M: rewards
        // follow the locked coins. (The pool and the seeded stake add to the
        // founder's balance through the pool grant, which is not in
        // `grants()[2]`, so that grant's own releases are what is removed.)
        let founder_pays =
            balance(owners().founder) - state.grants()[2].released - state.grants()[5].released;
        let treasury_pays = balance(owners().treasury) - state.grants()[1].released;
        assert!(
            founder_pays * 5 / 2 >= treasury_pays * 99 / 100
                && founder_pays * 5 / 2 <= treasury_pays * 101 / 100,
            "founder 100M vs treasury 250M: {founder_pays} vs {treasury_pays}"
        );
    }
}
