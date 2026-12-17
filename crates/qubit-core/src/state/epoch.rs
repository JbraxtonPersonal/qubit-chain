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

    /// Compute the set for the next epoch from the registry and the set in
    /// force, remember it, and record each validator's status.
    pub(super) fn run_epoch_boundary(&mut self, height: u64) -> Result<(), CoreError> {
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
