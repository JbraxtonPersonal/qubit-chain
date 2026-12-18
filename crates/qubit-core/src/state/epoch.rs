//! Epoch boundaries: when the active set is recomputed, and which sets the
//! state remembers.

use super::StateMachine;
use crate::account::{Address, Amount};
use crate::active_set::{select_active_set, ActiveSet};
use crate::error::CoreError;
use crate::minting::mul_div_floor;
use crate::registry::ValidatorStatus;

/// How many epochs' sets are kept. The current one, and the one before it so
/// a certificate for a block near the boundary can still be checked against
/// the set that signed it. Withdrawn-but-slashable validators stay in the
/// registry for the whole unbonding period, so evidence against them does not
/// depend on this history.
pub const ACTIVE_SET_HISTORY: usize = 2;

impl StateMachine {
    /// The sets in force, oldest first.
    pub fn active_sets(&self) -> &[ActiveSet] {
        &self.active_sets
    }

    /// The set that validates the block at `height`: the latest one that has
    /// started by then. `None` before the first set exists, or for a height
    /// older than the history kept.
    pub fn active_set_at(&self, height: u64) -> Option<&ActiveSet> {
        self.active_sets
            .iter()
            .rev()
            .find(|s| s.start_height <= height)
    }

    /// Whether the block at `height` ends an epoch. The set it computes starts
    /// one block later, so nobody changes the rules in the middle of a round.
    pub(super) fn is_epoch_boundary(&self, height: u64) -> bool {
        height > 0 && height % self.staking.epoch_blocks == 0
    }

    /// Hand the fixed genesis validators over to the open set. Runs once, in the
    /// last block before the first staking block, so that block already has a
    /// set to be certified by.
    ///
    /// Each genesis validator with a bond becomes a registry entry holding that
    /// bond (the coins move from the fixed list into the registry, so the
    /// supply does not change; the old list stays as a record, because the
    /// last version 1 block is still checked against it), and the first active set is chosen from them
    /// with no minimum bond and no change limit: the genesis validators were
    /// picked by the people who started the network, and there is nobody
    /// before them to keep continuity with. If that leaves no validator the
    /// block is refused rather than starting a network that can never reach
    /// quorum.
    pub(super) fn activate_staking(&mut self, start_height: u64) -> Result<(), CoreError> {
        for id in self.validator_ids().collect::<Vec<_>>() {
            let bond = self.validator_bonds[id as usize];
            if bond == 0 {
                continue;
            }
            let key = self.validator_set.dsa(id).0;
            let kem = self.validator_set.kem(id).0;
            self.registry.bond(&key, &kem, bond, 1)?;
        }
        let first = select_active_set(&self.registry, &[], start_height, 1, &self.staking);
        if first.members.is_empty() {
            return Err(CoreError::InvalidValidator { id: 0 });
        }
        self.registry
            .refresh_statuses(|key| first.position_of(key).is_some());
        self.active_sets.push(first);
        // The first staking block starts on the flat minimum.
        self.base_fee = self.staking.fee.min_base_fee;
        Ok(())
    }

    /// End the downtime window: everyone starts the next one at zero.
    /// Absence is counted and visible in state but costs nothing. The
    /// certificate a proposer assembles decides who looks absent, so a penalty
    /// would hand proposers a way to hurt validators; punishing downtime needs
    /// a proof of absence that a proposer cannot shape, and waits for one.
    fn close_downtime_window(&mut self) {
        self.registry.reset_missed();
    }

    /// Compute the set for the next epoch from the registry and the set in
    /// force, remember it, and record each validator's status.
    pub(super) fn run_epoch_boundary(&mut self, height: u64) -> Result<(), CoreError> {
        self.close_downtime_window();
        self.mint_epoch_rewards(height)?;
        let previous = self
            .active_sets
            .last()
            .map(|s| s.members.as_slice())
            .unwrap_or(&[]);
        let next = select_active_set(
            &self.registry,
            previous,
            height.checked_add(1).ok_or(CoreError::Overflow)?,
            self.min_bond()?,
            &self.staking,
        );

        self.registry
            .refresh_statuses(|key| next.position_of(key).is_some());
        self.active_sets.push(next);
        if self.active_sets.len() > ACTIVE_SET_HISTORY {
            let excess = self.active_sets.len() - ACTIVE_SET_HISTORY;
            self.active_sets.drain(..excess);
        }
        Ok(())
    }

    /// Pay the epoch that just ended: new coins, shared in proportion to stake
    /// among the validators that held seats through it and the locked
    /// allocations that earn rewards.
    ///
    /// Only voting stake counts toward the bonded target that sets the rate,
    /// because only voting stake secures the chain. Locked coins that earn
    /// still share the payout, so they dilute the validators' share a little;
    /// that is the price of letting founder, treasury and reserve coins take
    /// part in issuance without any say in consensus.
    ///
    /// Everything is paid to an account, spendable at once, and nothing is
    /// bonded automatically. Jailed and banned validators earn nothing, and
    /// unbonding stake earns nothing: it no longer backs the chain. Only the
    /// coins actually paid are created, so rounding never mints a remainder.
    fn mint_epoch_rewards(&mut self, height: u64) -> Result<(), CoreError> {
        let Some(set) = self.active_sets.last() else {
            return Ok(());
        };
        let mut stakes: Vec<(Address, Amount)> = Vec::new();
        let mut voting: Amount = 0;
        for m in &set.members {
            let Some(entry) = self.registry.get(&m.key) else {
                continue;
            };
            // Paid on the power the member held through the epoch, not on what
            // it holds now: a top-up in the last block did not secure anything,
            // and stake above the cap never voted. Never more than is bonded,
            // since stake on its way out no longer backs the chain.
            let stake = m.power.min(entry.bonded);
            let paid = !entry.banned && entry.status != ValidatorStatus::Jailed;
            if paid && stake > 0 {
                stakes.push((Address::from_public_key(&m.key), stake));
                voting = voting.checked_add(stake).ok_or(CoreError::Overflow)?;
            }
        }
        if voting == 0 {
            return Ok(());
        }
        let mut total = voting;
        let mut locked_grants: Amount = 0;
        for g in &self.grants {
            let locked = g.locked();
            locked_grants = locked_grants
                .checked_add(locked)
                .ok_or(CoreError::Overflow)?;
            if g.earns_rewards && locked > 0 {
                stakes.push((g.owner, locked));
                total = total.checked_add(locked).ok_or(CoreError::Overflow)?;
            }
        }
        let supply = self.total_supply().ok_or(CoreError::Overflow)?;
        // The supply that could vote: everything not locked in a grant. It is
        // never below the voting stake itself.
        let eligible = supply.saturating_sub(locked_grants).max(voting);
        let minted = self
            .staking
            .mint
            .epoch_mint(voting, eligible, supply, height, self.staking.epoch_blocks)
            .ok_or(CoreError::Overflow)?;
        for (address, stake) in stakes {
            let share = mul_div_floor(minted, stake, total).ok_or(CoreError::Overflow)?;
            let account = self.accounts.entry(address).or_default();
            account.balance = account
                .balance
                .checked_add(share)
                .ok_or(CoreError::Overflow)?;
        }
        Ok(())
    }
}
