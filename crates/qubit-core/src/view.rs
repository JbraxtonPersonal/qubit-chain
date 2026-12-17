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

const PROPOSER_DOMAIN: &[u8] = b"qubit/proposer/v1";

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

    /// Who proposes at `height` and `round`: a draw weighted by voting power,
    /// so a validator with twice the weight proposes about twice as often.
    ///
    /// The draw is a hash of public values only (chain id, height, round), so
    /// every node computes the same answer and nobody can steer it by what
    /// they put in a block. It is a long-run proportion, not a repeating
    /// schedule: a validator with 10% of the weight proposes about one height
    /// in ten, not exactly every tenth. The 128-bit draw is reduced modulo the
    /// total weight; the weights in play are many orders of magnitude below
    /// 2^128, so the bias that introduces is negligible.
    pub fn weighted_proposer(&self, chain_id: &[u8; 32], height: u64, round: u32) -> ValidatorId {
        let total = self.total_power();
        if total == 0 {
            // No weight to draw from; any fixed rule is as good, and this one
            // cannot divide by zero.
            return ((height.wrapping_add(round as u64)) % self.len().max(1) as u64) as ValidatorId;
        }
        let mut input = Vec::with_capacity(PROPOSER_DOMAIN.len() + 32 + 8 + 4);
        input.extend_from_slice(PROPOSER_DOMAIN);
        input.extend_from_slice(chain_id);
        input.extend_from_slice(&height.to_be_bytes());
        input.extend_from_slice(&round.to_be_bytes());
        let digest = qubit_crypto::hash256(&input);
        let draw = u128::from_be_bytes(digest[..16].try_into().expect("16 bytes")) % total;

        let mut upto: Amount = 0;
        for id in self.ids() {
            upto += self.power(id); // cannot pass `total`, which fits
            if draw < upto {
                return id;
            }
        }
        unreachable!("the draw is below the total, so some validator holds it")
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
    fn the_proposer_draw_is_deterministic_and_never_picks_a_zero_weight_seat() {
        let v = view(&[0, 5, 0, 5]);
        let chain = [1u8; 32];
        for h in 0..200u64 {
            let p = v.weighted_proposer(&chain, h, 0);
            assert_eq!(p, v.weighted_proposer(&chain, h, 0));
            assert!(p == 1 || p == 3, "height {h} picked {p}");
        }
    }

    #[test]
    fn proposers_come_up_in_proportion_to_weight() {
        let v = view(&[700, 100, 100, 100]);
        let chain = [2u8; 32];
        let mut counts = [0u32; 4];
        let draws = 20_000u64;
        for h in 1..=draws {
            counts[v.weighted_proposer(&chain, h, 0) as usize] += 1;
        }
        let share = |i: usize| counts[i] as f64 / draws as f64;
        assert!((share(0) - 0.7).abs() < 0.02, "whale share {}", share(0));
        for i in 1..4 {
            assert!((share(i) - 0.1).abs() < 0.02, "seat {i} share {}", share(i));
        }
    }

    #[test]
    fn a_later_round_can_pick_someone_else_and_other_chains_draw_differently() {
        let v = view(&[100; 8]);
        let a = [3u8; 32];
        let b = [4u8; 32];
        let by_round: std::collections::HashSet<_> =
            (0..32).map(|r| v.weighted_proposer(&a, 10, r)).collect();
        assert!(by_round.len() > 1, "rounds must not all pick the same seat");
        let differs =
            (0..64u64).any(|h| v.weighted_proposer(&a, h, 0) != v.weighted_proposer(&b, h, 0));
        assert!(differs);
    }

    #[test]
    fn an_empty_weight_falls_back_without_dividing_by_zero() {
        let v = view(&[0, 0, 0]);
        let p = v.weighted_proposer(&[0u8; 32], 7, 1);
        assert!(v.contains(p));
    }

    #[test]
    fn a_full_size_view_numbers_every_validator() {
        let v = view(&vec![1; 256]);
        assert_eq!(v.ids().count(), 256);
        assert_eq!(v.total_power(), 256);
    }
}
