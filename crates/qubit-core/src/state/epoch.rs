//! Epoch boundaries: when the active set is recomputed, and which sets the
//! state remembers.

use super::StateMachine;
use crate::active_set::{select_active_set, ActiveSet};
use crate::error::CoreError;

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
        Ok(())
    }

    /// End the downtime window: every member of the set that just finished
    /// that missed more than half the blocks is slashed and jailed for one
    /// epoch, and everyone starts the next window at zero. Runs before the next
    /// set is chosen, so a jailed validator is already out of it.
    fn punish_downtime(&mut self, height: u64) -> Result<(), CoreError> {
        let limit = u32::try_from(self.staking.epoch_blocks / 2).unwrap_or(u32::MAX);
        let until = height
            .checked_add(self.staking.epoch_blocks)
            .ok_or(CoreError::Overflow)?;
        let offenders: Vec<_> = self
            .active_sets
            .last()
            .map(|set| set.members.as_slice())
            .unwrap_or(&[])
            .iter()
            .filter(|m| {
                self.registry
                    .get(&m.key)
                    .is_some_and(|e| e.missed_blocks > limit)
            })
            .map(|m| m.key)
            .collect();
        for key in offenders {
            self.registry.slash(&key, self.staking.downtime_slash_bps)?;
            self.registry.jail(&key, until)?;
        }
        self.registry.reset_missed();
        Ok(())
    }

    /// Compute the set for the next epoch from the registry and the set in
    /// force, remember it, and record each validator's status.
    pub(super) fn run_epoch_boundary(&mut self, height: u64) -> Result<(), CoreError> {
        self.punish_downtime(height)?;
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
}
