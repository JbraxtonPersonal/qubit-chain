//! The validators of one height, as consensus sees them: who they are and how
//! much each one's vote weighs.
//!
//! Votes and certificates name validators by a small number. That number only
//! means something together with the set it was assigned in, and the set
//! changes from epoch to epoch. A view bundles the two, so a vote is always
//! read against the set that was in force for its own height, never against
//! whatever the chain looks like now.

use qubit_crypto::DsaPublicKey;

use crate::account::Amount;
use crate::bitmap::ValidatorBitmap;
use crate::validator::ValidatorId;
use crate::validator_set::ValidatorSetKeys;

/// Anything that can say which key a validator number signs with.
pub trait SigningKeys {
    fn signing_key(&self, id: ValidatorId) -> Option<&DsaPublicKey>;
}

impl SigningKeys for ValidatorSetKeys {
    fn signing_key(&self, id: ValidatorId) -> Option<&DsaPublicKey> {
        self.contains(id).then(|| self.dsa(id))
    }
}

/// Signing keys and voting powers for the validators of one height, indexed by
/// validator number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorView {
    keys: Vec<DsaPublicKey>,
    powers: Vec<Amount>,
}

impl ValidatorView {
    /// Build a view from keys and powers of equal length. The caller vouches
    /// that the powers sum to a number that fits, which the state's own
    /// checks already guarantee.
    pub(crate) fn from_parts(keys: Vec<DsaPublicKey>, powers: Vec<Amount>) -> Self {
        debug_assert_eq!(keys.len(), powers.len());
        Self { keys, powers }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn contains(&self, id: ValidatorId) -> bool {
        (id as usize) < self.keys.len()
    }

    /// Every validator number in the view. Built from a `usize` range because a
    /// set of exactly 256 has a count that does not fit in a `ValidatorId`.
    pub fn ids(&self) -> impl Iterator<Item = ValidatorId> {
        (0..self.keys.len()).map(|i| i as ValidatorId)
    }

    /// Voting power of `id`; zero for a number outside the view.
    pub fn power(&self, id: ValidatorId) -> Amount {
        self.powers.get(id as usize).copied().unwrap_or(0)
    }

    pub fn total_power(&self) -> Amount {
        self.powers.iter().fold(0, |a, p| a.saturating_add(*p))
    }

    /// The smallest weight that is strictly more than two thirds of the total.
    /// Any two quorums overlap in more than a third of the weight.
    pub fn quorum_power(&self) -> Amount {
        let total = self.total_power();
        // floor(2*total/3) + 1, split so it cannot overflow.
        (total / 3) * 2 + (total % 3) * 2 / 3 + 1
    }

    /// The smallest weight that is strictly more than one third of the total.
    pub fn skip_power(&self) -> Amount {
        self.total_power() / 3 + 1
    }

    /// Combined weight of the validators in `mask`.
    pub fn mask_power(&self, mask: &ValidatorBitmap) -> Amount {
        self.ids()
            .filter(|id| mask.contains(*id as usize))
            .map(|id| self.power(id))
            .fold(0, Amount::saturating_add)
    }

    /// The number a public key has in this view, if it is a member.
    pub fn position_of(&self, key: &[u8; qubit_crypto::DSA_PUBKEY_LEN]) -> Option<ValidatorId> {
        self.keys
            .iter()
            .position(|k| &k.0 == key)
            .map(|i| i as ValidatorId)
    }
}

impl SigningKeys for ValidatorView {
    fn signing_key(&self, id: ValidatorId) -> Option<&DsaPublicKey> {
        self.keys.get(id as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_crypto::DSA_PUBKEY_LEN;

    fn view(powers: &[Amount]) -> ValidatorView {
        let keys = (0..powers.len())
            .map(|i| DsaPublicKey([i as u8; DSA_PUBKEY_LEN]))
            .collect();
        ValidatorView::from_parts(keys, powers.to_vec())
    }

    #[test]
    fn quorum_is_just_over_two_thirds_and_skip_just_over_one_third() {
        let v = view(&[10, 10, 10, 10]);
        assert_eq!(v.total_power(), 40);
        assert_eq!(v.quorum_power(), 27);
        assert_eq!(v.skip_power(), 14);
        assert!(v.quorum_power() * 3 > v.total_power() * 2);
        assert!((v.quorum_power() - 1) * 3 <= v.total_power() * 2);
    }

    #[test]
    fn weights_not_head_counts_decide_a_quorum() {
        // One whale of 70 against three of 10: the whale alone is a quorum.
        let v = view(&[70, 10, 10, 10]);
        let mut mask = ValidatorBitmap::empty(4);
        mask.set(0);
        assert!(v.mask_power(&mask) >= v.quorum_power());
        let mut small = ValidatorBitmap::empty(4);
        for i in 1..4 {
            small.set(i);
        }
        assert!(v.mask_power(&small) < v.quorum_power());
    }

    #[test]
    fn numbers_outside_the_view_have_no_power_and_no_key() {
        let v = view(&[5, 5]);
        assert_eq!(v.power(9), 0);
        assert!(v.signing_key(9).is_none());
        assert!(!v.contains(2));
    }

    #[test]
    fn a_key_is_found_at_its_number() {
        let v = view(&[5, 5, 5]);
        assert_eq!(v.position_of(&[1u8; DSA_PUBKEY_LEN]), Some(1));
        assert_eq!(v.position_of(&[9u8; DSA_PUBKEY_LEN]), None);
    }

    #[test]
    fn a_full_size_view_numbers_every_validator() {
        let v = view(&vec![1; 256]);
        assert_eq!(v.ids().count(), 256);
        assert_eq!(v.total_power(), 256);
    }
}
