//! Which validators a block's votes are read against.

use super::StateMachine;
use crate::protocol::STAKING_VERSION;
use crate::registry::ValidatorKey;
use crate::view::ValidatorView;
use qubit_crypto::DsaPublicKey;

impl StateMachine {
    /// The validators whose votes count at `height`.
    ///
    /// From the protocol version that introduces staking, that is the active
    /// set of the epoch containing `height`, with the powers it was given at
    /// the boundary: the set does not change in the middle of an epoch, and an
    /// old height keeps the set it had. Before that version, or before the
    /// first set exists, it is the fixed genesis set weighed by what each
    /// validator has bonded right now.
    pub fn view_at(&self, height: u64) -> ValidatorView {
        if let Some(view) = self.epoch_view(height) {
            return view;
        }
        let keys = self
            .validator_ids()
            .map(|id| self.validator_set.dsa(id).clone())
            .collect();
        let powers = self
            .validator_ids()
            .map(|id| self.voting_power(id))
            .collect();
        ValidatorView::from_parts(keys, powers)
    }

    /// Like [`Self::view_at`], but for reading the commit of a block that is
    /// already final. Before staking exists, a validator that the block itself
    /// slashed still counts for the commit it signed, so every genesis
    /// validator is weighed by its bond whether or not it is still active.
    pub fn commit_view_at(&self, height: u64) -> ValidatorView {
        if let Some(view) = self.epoch_view(height) {
            return view;
        }
        let keys = self
            .validator_ids()
            .map(|id| self.validator_set.dsa(id).clone())
            .collect();
        ValidatorView::from_parts(keys, self.validator_bonds.clone())
    }

    /// Weight a commit of the block at `height` must reach. Before staking it
    /// is measured against the validators that are active now, as it always
    /// was, even though the signers are weighed by bond (see
    /// [`Self::commit_view_at`]).
    pub fn commit_quorum_at(&self, height: u64) -> crate::account::Amount {
        match self.epoch_view(height) {
            Some(view) => view.quorum_power(),
            None => self.quorum_power(),
        }
    }

    /// Keys of the validators whose consensus messages are worth reading
    /// right now: the fixed genesis validators until a first active set
    /// exists, then the members of the newest two sets (the one in force and
    /// the one that was in force just before, whose last votes may still be
    /// arriving). A filter against noise only: every message is still checked
    /// against the set that applies to its own height.
    pub fn consensus_participants(&self) -> Vec<ValidatorKey> {
        if self.active_sets.is_empty() {
            return self
                .validator_ids()
                .map(|id| self.validator_set.dsa(id).0)
                .collect();
        }
        let mut keys: Vec<ValidatorKey> = self
            .active_sets
            .iter()
            .rev()
            .take(2)
            .flat_map(|set| set.members.iter().map(|m| m.key))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    fn epoch_view(&self, height: u64) -> Option<ValidatorView> {
        if self.protocol.version_at(height) < STAKING_VERSION {
            return None;
        }
        let set = self.active_set_at(height)?;
        let keys = set.members.iter().map(|m| DsaPublicKey(m.key)).collect();
        let powers = set.members.iter().map(|m| m.power).collect();
        Some(ValidatorView::from_parts(keys, powers))
    }
}
