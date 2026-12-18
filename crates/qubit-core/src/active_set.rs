//! Choosing who validates: the active set for an epoch.
//!
//! This is pure selection logic. It reads the registry and the previous set
//! and returns the next one, with no state of its own, so every rule can be
//! tested on its own and every node reaches the same answer from the same
//! inputs.
//!
//! The rules, in order:
//!
//! 1. Only validators that are not banned, not jailed and hold at least the
//!    minimum bond can be in the set.
//! 2. Members of the previous set that are still eligible stay, unless pushed
//!    out below.
//! 3. Candidates are ranked by bonded stake, ties broken by public key bytes.
//!    They join in rank order. When the set is full a candidate takes the place
//!    of the weakest member only if it outranks that member.
//! 4. Voting power may grow by at most one third of the previous set's total
//!    per epoch, and that one budget is shared. Members already in the set
//!    spend it first, in key order, when they top up their bond (a partial
//!    top-up is granted when the budget runs short, and the rest waits for the
//!    next epoch). Joiners spend what is left: the first candidate that does
//!    not fit, and everyone ranked below it, waits.
//! 5. Voting power is bonded stake, capped by water-filling so that no member
//!    holds more than the cap share, once the set is large enough for a cap
//!    to be possible.
//!
//! Power that leaves is limited the same way, with one exception.
//!
//! - A member that is banned or jailed is removed at once. It has misbehaved,
//!   and its stake is being cut or frozen.
//! - Every other reduction (a member unbonding, or falling below the minimum
//!   bond) shares one budget of a third of the previous total per epoch, spent
//!   in key order, with a partial grant when it runs short. What does not fit
//!   waits for the next epoch. Without this, a few members leaving together
//!   would hand most of the power to whoever is left in one step, and the
//!   whole set could empty out.
//! - Waiting power is never larger than the stake the member still has locked,
//!   bonded or on its way back, because both are slashable. Stake that has
//!   gone entirely backs no power, whatever the budget says.
//! - The set never shrinks below four members while stake still backs them
//!   (or below its previous size, if that was smaller). The members kept are
//!   those with the most backing.
//! - A top-up is limited too, because someone choosing to add stake could
//!   otherwise take most of the voting power in a single epoch, for example one
//!   of four equal members raising its bond tenfold.
//!
//! A chain whose validators all leave still stops once their stake has been
//! withdrawn, since there is no one left to vote. That needs a coordinated
//! upgrade, not a rule in the set selection.

use std::collections::BTreeMap;

use crate::account::Amount;
use crate::codec::{checked_list_len, Decode, Encode};
use crate::error::CoreError;
use crate::registry::{Registry, RegistryEntry, StakingParams, ValidatorKey, ValidatorStatus};
use crate::validator::MAX_VALIDATORS;

/// One validator in an epoch's set and the voting power it holds there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub key: ValidatorKey,
    pub power: Amount,
}

/// The validators of one epoch, in key order. Position in `members` is the
/// validator's id for that epoch only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSet {
    /// First block this set validates.
    pub start_height: u64,
    pub members: Vec<Member>,
}

impl ActiveSet {
    pub fn total_power(&self) -> Amount {
        self.members
            .iter()
            .fold(0, |acc, m| acc.saturating_add(m.power))
    }

    /// The position of `key` in this set, if it is a member.
    pub fn position_of(&self, key: &ValidatorKey) -> Option<usize> {
        self.members.binary_search_by(|m| m.key.cmp(key)).ok()
    }
}

/// The set is never allowed to shrink below this many members (or below its
/// previous size, if that was smaller) while stake still backs them. Four is
/// the smallest set that tolerates one faulty member.
pub const MIN_VIABLE_MEMBERS: usize = 4;

fn eligible(entry: &RegistryEntry, min_bond: Amount) -> bool {
    !entry.banned && entry.status != ValidatorStatus::Jailed && entry.bonded >= min_bond
}

/// Rank order: more stake first, then the smaller key. Returns true when
/// `a` ranks strictly above `b`.
fn outranks(a: (&ValidatorKey, Amount), b: (&ValidatorKey, Amount)) -> bool {
    a.1 > b.1 || (a.1 == b.1 && a.0 < b.0)
}

/// floor(a * b / c) without overflow, for b <= c. Splitting `a` keeps every
/// product small, so this is exact for any `a`.
fn mul_div(a: Amount, b: Amount, c: Amount) -> Amount {
    (a / c) * b + (a % c) * b / c
}

/// Limit every power to the cap share of the total, by water-filling: cap the
/// largest, recompute what is left, and repeat until nobody is over. Powers at
/// or under the cap are untouched.
///
/// Meaningful only with enough members for the cap to be satisfiable (at least
/// `10_000 / cap_bps`, more in practice); the caller checks that.
pub fn cap_powers(powers: &mut [Amount], cap_bps: u64) {
    let bps = Amount::from(cap_bps);
    let mut sorted: Vec<Amount> = powers.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));

    // `suffix` is what the members below the first `capped` ones hold.
    let mut suffix: Amount = sorted.iter().sum();
    for (capped, &next) in sorted.iter().enumerate() {
        let capped = capped as Amount;
        let Some(room) = 10_000u128.checked_sub(capped * bps).filter(|r| *r >= bps) else {
            return;
        };
        // If `capped` members sit at the cap `c`, then c = bps * (suffix + capped * c)
        // / 10_000, which solves to the line below.
        let cap = mul_div(suffix, bps, room);
        if next <= cap {
            for p in powers.iter_mut() {
                *p = (*p).min(cap);
            }
            return;
        }
        suffix -= next;
    }
}

/// The set for the next epoch.
///
/// `previous` is the set now in force (empty before the first one, in which
/// case there is nothing to protect and the top candidates all join).
pub fn select_active_set(
    registry: &Registry,
    previous: &[Member],
    start_height: u64,
    min_bond: Amount,
    params: &StakingParams,
) -> ActiveSet {
    // A third of the power that was in force may leave, and a third may be
    // added. Both are measured against what was in force.
    let previous_total = previous
        .iter()
        .fold(0 as Amount, |acc, m| acc.saturating_add(m.power));
    let mut exit_budget = previous_total / 3;

    // Who stays. Banned, jailed and vanished validators go at once. Everyone
    // else may be reduced, but only as far as the exit budget allows and never
    // to less than they still have locked; stake that has gone backs no power.
    let mut members: BTreeMap<ValidatorKey, Amount> = BTreeMap::new();
    // Those held back from leaving, as (backing, key, power) for the floor below.
    let mut leavers: Vec<(Amount, ValidatorKey, Amount)> = Vec::new();
    for old in previous {
        let Some(entry) = registry.get(&old.key) else {
            continue;
        };
        if entry.banned || entry.status == ValidatorStatus::Jailed {
            continue;
        }
        let backing = entry.locked().unwrap_or(0);
        // What the stake supports with nothing holding it back.
        let backed = old.power.min(backing);
        let wanted = if eligible(entry, min_bond) {
            entry.bonded.min(old.power)
        } else {
            0
        };
        // Power that cannot be kept costs nothing; the rest costs budget.
        let reduction = backed.saturating_sub(wanted);
        let grant = reduction.min(exit_budget);
        exit_budget -= grant;
        let power = backed - grant;
        if power > 0 {
            members.insert(old.key, power);
        } else if backed > 0 {
            // Would have left, but still has stake behind it.
            leavers.push((backed, old.key, backed));
        }
    }

    // With nobody left to keep continuity with, there is nothing to protect.
    let mut budget = if members.is_empty() {
        Amount::MAX
    } else {
        previous_total / 3
    };

    // Top-ups by members, before any joiner. A member already at the cap asks
    // for nothing more, so a large stake held back by the cap does not eat the
    // budget every epoch for power it would never receive.
    let ceiling = if previous.len() >= params.cap_min_validators {
        mul_div(previous_total, Amount::from(params.cap_bps), 10_000)
    } else {
        Amount::MAX
    };
    for old in previous {
        let Some(power) = members.get_mut(&old.key) else {
            continue;
        };
        let bonded = registry.get(&old.key).map_or(0, |e| e.bonded);
        let want = bonded.min(ceiling.max(old.power));
        if want > old.power {
            let grant = (want - old.power).min(budget);
            *power = old.power + grant;
            budget -= grant;
        }
    }

    let mut candidates: Vec<(ValidatorKey, Amount)> = registry
        .iter()
        .filter(|(key, entry)| eligible(entry, min_bond) && !members.contains_key(*key))
        .map(|(key, entry)| (*key, entry.bonded))
        .collect();
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    for (key, stake) in candidates {
        if stake > budget {
            break;
        }
        if members.len() >= params.max_active {
            // The weakest member is the one that ranks below all the others.
            let weakest = members
                .iter()
                .map(|(k, s)| (*k, *s))
                .reduce(|a, b| {
                    if outranks((&a.0, a.1), (&b.0, b.1)) {
                        b
                    } else {
                        a
                    }
                })
                .expect("a full set has members");
            if !outranks((&key, stake), (&weakest.0, weakest.1)) {
                // Candidates are in rank order, so no later one does either.
                break;
            }
            members.remove(&weakest.0);
        }
        budget -= stake;
        members.insert(key, stake);
    }

    // Never fewer members than the floor while some stake still backs them.
    // This runs after the joiners, so a leaver is only held back when nobody
    // has taken its place. The best backed leavers stay, ties broken by key.
    let floor = previous.len().min(MIN_VIABLE_MEMBERS);
    if members.len() < floor {
        leavers.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        for (_, key, power) in leavers {
            if members.len() >= floor {
                break;
            }
            members.insert(key, power);
        }
    }

    let mut powers: Vec<Amount> = members.values().copied().collect();
    if members.len() >= params.cap_min_validators {
        cap_powers(&mut powers, params.cap_bps);
    }
    ActiveSet {
        start_height,
        members: members
            .into_keys()
            .zip(powers)
            .map(|(key, power)| Member { key, power })
            .collect(),
    }
}

impl Encode for ActiveSet {
    fn encode(&self, out: &mut Vec<u8>) {
        self.start_height.encode(out);
        (self.members.len() as u32).encode(out);
        for m in &self.members {
            m.key.encode(out);
            m.power.encode(out);
        }
    }
}

impl Decode for ActiveSet {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (start_height, mut off) = u64::decode(buf)?;
        let (count, n) = u32::decode(&buf[off..])?;
        off += n;
        let (count, _) = checked_list_len(count, buf.len() - off)?;
        if count > MAX_VALIDATORS {
            return Err(CoreError::InvalidEncoding);
        }
        let mut members: Vec<Member> = Vec::with_capacity(count);
        for _ in 0..count {
            let (key, n) = <ValidatorKey>::decode(&buf[off..])?;
            off += n;
            let (power, n) = Amount::decode(&buf[off..])?;
            off += n;
            // Strictly increasing keys: one encoding per set, no duplicates.
            if members.last().is_some_and(|l| l.key >= key) {
                return Err(CoreError::InvalidEncoding);
            }
            members.push(Member { key, power });
        }
        let set = ActiveSet {
            start_height,
            members,
        };
        // The total has to be a number that fits.
        set.members
            .iter()
            .try_fold(0 as Amount, |acc, m| acc.checked_add(m.power))
            .ok_or(CoreError::InvalidEncoding)?;
        Ok((set, off))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_crypto::{DSA_PUBKEY_LEN, KEM_PUBKEY_LEN};

    fn key(n: u8) -> ValidatorKey {
        [n; DSA_PUBKEY_LEN]
    }

    fn registry_of(stakes: &[(u8, Amount)]) -> Registry {
        let mut r = Registry::new();
        for (n, stake) in stakes {
            r.bond(&key(*n), &[*n; KEM_PUBKEY_LEN], *stake, 1).unwrap();
        }
        r
    }

    fn params(max_active: usize) -> StakingParams {
        StakingParams {
            max_active,
            ..StakingParams::MAINLINE
        }
    }

    fn keys_of(set: &ActiveSet) -> Vec<u8> {
        set.members.iter().map(|m| m.key[0]).collect()
    }

    fn pick(r: &Registry, prev: &[Member], max_active: usize) -> ActiveSet {
        select_active_set(r, prev, 1, 1, &params(max_active))
    }

    #[test]
    fn the_first_set_takes_the_top_candidates_by_stake() {
        let r = registry_of(&[(1, 10), (2, 50), (3, 30), (4, 40)]);
        let set = pick(&r, &[], 3);
        assert_eq!(
            keys_of(&set),
            vec![2, 3, 4],
            "in key order, strongest three"
        );
        assert_eq!(set.total_power(), 120);
    }

    #[test]
    fn equal_stake_is_broken_by_the_smaller_key() {
        let r = registry_of(&[(5, 10), (3, 10), (4, 10)]);
        assert_eq!(keys_of(&pick(&r, &[], 2)), vec![3, 4]);
    }

    #[test]
    fn banned_jailed_and_underfunded_validators_are_left_out() {
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 5)]);
        r.ban(&key(1)).unwrap();
        r.jail(&key(2), 10).unwrap();
        let set = select_active_set(&r, &[], 1, 50, &params(10));
        assert_eq!(keys_of(&set), vec![3]);
    }

    #[test]
    fn a_member_that_stops_being_eligible_leaves_at_once() {
        let r = registry_of(&[(1, 100), (2, 100), (3, 100)]);
        let first = pick(&r, &[], 10);
        let mut r2 = r.clone();
        r2.jail(&key(2), 10).unwrap();
        let next = pick(&r2, &first.members, 10);
        assert_eq!(keys_of(&next), vec![1, 3]);
    }

    #[test]
    fn joiners_are_limited_to_a_third_of_the_power_and_the_rest_wait() {
        // Four members of 100 each: 400 in force, so 133 may join.
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100)]);
        let first = pick(&r, &[], 100);
        for n in 5..=7 {
            r.bond(&key(n), &[n; KEM_PUBKEY_LEN], 100, 1).unwrap();
        }
        let second = pick(&r, &first.members, 100);
        assert_eq!(
            keys_of(&second),
            vec![1, 2, 3, 4, 5],
            "only one joiner fits"
        );
        // The queue is not lost: the next epoch admits more.
        let third = pick(&r, &second.members, 100);
        assert_eq!(keys_of(&third), vec![1, 2, 3, 4, 5, 6]);
        let fourth = pick(&r, &third.members, 100);
        assert_eq!(keys_of(&fourth), vec![1, 2, 3, 4, 5, 6, 7]);
    }

    fn power_of(set: &ActiveSet, n: u8) -> Amount {
        set.members
            .iter()
            .find(|m| m.key == key(n))
            .map_or(0, |m| m.power)
    }

    #[test]
    fn a_top_up_cannot_take_over_the_set_in_one_epoch() {
        // Four equal members; one raises its bond tenfold.
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100)]);
        let first = pick(&r, &[], 10);
        r.bond(&key(1), &[1; KEM_PUBKEY_LEN], 900, 1).unwrap();

        let second = pick(&r, &first.members, 10);
        // A third of 400 may be added: 133, not the 900 asked for.
        assert_eq!(power_of(&second, 1), 233);
        assert_eq!(second.total_power(), 533);

        // The rest follows in later epochs, never faster than a third.
        let third = pick(&r, &second.members, 10);
        assert!(power_of(&third, 1) - power_of(&second, 1) <= second.total_power() / 3);
        assert!(power_of(&third, 1) > power_of(&second, 1));
    }

    #[test]
    fn a_smaller_stake_takes_effect_at_once() {
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100)]);
        let first = pick(&r, &[], 10);
        r.begin_unbond(&key(1), 60, 99).unwrap();
        let second = pick(&r, &first.members, 10);
        assert_eq!(power_of(&second, 1), 40);
        assert_eq!(power_of(&second, 2), 100);
    }

    #[test]
    fn top_ups_are_served_before_joiners_and_in_key_order() {
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (9, 50)]);
        let first = pick(&r, &[], 3);
        assert_eq!(keys_of(&first), vec![1, 2, 3]);
        r.bond(&key(3), &[3; KEM_PUBKEY_LEN], 400, 1).unwrap();
        r.bond(&key(2), &[2; KEM_PUBKEY_LEN], 400, 1).unwrap();
        // Budget is 100. Key 2 comes before key 3, so it takes all of it, and
        // the candidate waits behind both.
        let second = pick(&r, &first.members, 4);
        assert_eq!(power_of(&second, 2), 200);
        assert_eq!(power_of(&second, 3), 100);
        assert_eq!(power_of(&second, 9), 0);
    }

    #[test]
    fn a_member_held_at_the_cap_does_not_use_up_the_budget() {
        // Ten members, one of which holds far more stake than the cap lets it
        // use. It must not ask for the extra every epoch.
        let mut stakes: Vec<(u8, Amount)> = (1..=9).map(|n| (n, 1_000)).collect();
        stakes.push((10, 1_000_000));
        let r = registry_of(&stakes);
        let first = pick(&r, &[], 20);
        let cap = mul_div(first.total_power(), 2_000, 10_000);
        assert!(power_of(&first, 10) <= cap);
        let second = pick(&r, &first.members, 20);
        assert_eq!(
            first.members, second.members,
            "nothing changed, so nothing moves"
        );
    }

    #[test]
    fn a_stronger_candidate_waits_rather_than_letting_a_weaker_one_skip_ahead() {
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100)]);
        let first = pick(&r, &[], 100); // 300 in force: budget 100
        r.bond(&key(8), &[8; KEM_PUBKEY_LEN], 150, 1).unwrap(); // too big
        r.bond(&key(9), &[9; KEM_PUBKEY_LEN], 60, 1).unwrap(); // would fit
        let second = pick(&r, &first.members, 100);
        assert_eq!(keys_of(&second), vec![1, 2, 3], "strict rank order");
    }

    #[test]
    fn a_full_set_is_entered_only_by_outranking_the_weakest_member() {
        let mut r = registry_of(&[(1, 100), (2, 90), (3, 80)]);
        let first = pick(&r, &[], 3);
        r.bond(&key(4), &[4; KEM_PUBKEY_LEN], 70, 1).unwrap();
        assert_eq!(
            keys_of(&pick(&r, &first.members, 3)),
            vec![1, 2, 3],
            "70 does not beat 80"
        );
        r.bond(&key(5), &[5; KEM_PUBKEY_LEN], 85, 1).unwrap();
        assert_eq!(
            keys_of(&pick(&r, &first.members, 3)),
            vec![1, 2, 5],
            "85 beats 80 and takes its place"
        );
    }

    #[test]
    fn the_cap_is_off_below_ten_validators_and_on_from_ten() {
        let mut stakes: Vec<(u8, Amount)> = vec![(1, 1_000)];
        for n in 2..=9 {
            stakes.push((n, 10));
        }
        let nine = pick(&registry_of(&stakes), &[], 100);
        assert_eq!(nine.members[0].power, 1_000, "nine members: no cap");

        stakes.push((10, 10));
        let ten = pick(&registry_of(&stakes), &[], 100);
        let total = ten.total_power();
        assert!(
            ten.members.iter().all(|m| m.power * 5 <= total),
            "no one over 20%"
        );
        assert!(ten.members[0].power < 1_000);
    }

    #[test]
    fn capping_leaves_small_stakes_alone_and_never_exceeds_the_share() {
        let mut powers = vec![1_000, 500, 10, 10, 10, 10, 10, 10, 10, 10];
        let small = powers[2..].to_vec();
        cap_powers(&mut powers, 2_000);
        let total: Amount = powers.iter().sum();
        assert!(powers.iter().all(|p| *p * 5 <= total));
        assert_eq!(&powers[2..], small.as_slice());
        assert_eq!(powers[0], powers[1], "both big ones sit at the cap");
    }

    #[test]
    fn capping_an_already_fair_set_changes_nothing() {
        let mut powers = vec![10; 10];
        cap_powers(&mut powers, 2_000);
        assert_eq!(powers, vec![10; 10]);
    }

    #[test]
    fn capping_holds_for_random_stakes_including_huge_ones() {
        // A fixed generator, so a failure reproduces.
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..300 {
            let n = 10 + (next() % 60) as usize;
            let scale: Amount = if round % 3 == 0 {
                Amount::MAX / 200
            } else {
                1_000_000
            };
            let mut powers: Vec<Amount> = (0..n)
                .map(|_| {
                    let skew = 1 + (next() % 100) as u128;
                    (scale / 100) * skew * skew / 100 + 1
                })
                .collect();
            let original = powers.clone();
            cap_powers(&mut powers, 2_000);
            let total: Amount = powers.iter().sum();
            assert!(
                powers.iter().all(|p| *p <= total / 5),
                "round {round}: someone over the cap"
            );
            assert!(powers.iter().zip(&original).all(|(p, o)| p <= o));
        }
    }

    #[test]
    fn the_result_does_not_depend_on_the_order_stake_was_added() {
        let a = registry_of(&[(1, 10), (2, 20), (3, 30), (4, 40)]);
        let b = registry_of(&[(4, 40), (2, 20), (1, 10), (3, 30)]);
        assert_eq!(pick(&a, &[], 3), pick(&b, &[], 3));
    }

    #[test]
    fn leaving_is_limited_to_a_third_of_the_power_per_epoch() {
        // Six members of 100: 600 in force, so 200 may leave per epoch.
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100), (5, 100), (6, 100)]);
        let first = pick(&r, &[], 10);
        // Keys 1, 2 and 3 all ask to leave completely.
        for n in 1..=3 {
            r.begin_unbond(&key(n), 100, 99).unwrap();
        }
        let second = pick(&r, &first.members, 10);
        // Key 1 and key 2 use the 200; key 3 keeps its place for now.
        assert_eq!(keys_of(&second), vec![3, 4, 5, 6]);
        assert_eq!(second.total_power(), 400);
        // Key 3 cannot go next: that would leave three members, under the floor
        // of four, while its stake is still locked.
        let third = pick(&r, &second.members, 10);
        assert_eq!(keys_of(&third), vec![3, 4, 5, 6]);
    }

    #[test]
    fn a_partial_exit_is_granted_when_the_budget_runs_short() {
        // Four of 100: 133 may leave. Keys 1 and 2 leave fully.
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100)]);
        let first = pick(&r, &[], 10);
        r.begin_unbond(&key(1), 100, 99).unwrap();
        r.begin_unbond(&key(2), 100, 99).unwrap();
        let second = pick(&r, &first.members, 10);
        // Key 1 would use 100 of the 133 and key 2 the other 33, leaving three
        // members. The floor of four puts key 1, the best backed leaver, back.
        assert_eq!(keys_of(&second), vec![1, 2, 3, 4]);
        assert_eq!(power_of(&second, 2), 67);
        assert_eq!(power_of(&second, 1), 100);
        assert!(second.total_power() >= 400 - 133);
    }

    #[test]
    fn the_set_does_not_drop_below_four_members_while_stake_backs_them() {
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100)]);
        let first = pick(&r, &[], 10);
        for n in 1..=4 {
            r.begin_unbond(&key(n), 100, 99).unwrap();
        }
        let mut set = first;
        for _ in 0..5 {
            set = pick(&r, &set.members, 10);
            assert_eq!(set.members.len(), 4, "still four while the stake is held");
            assert!(set.total_power() > 0);
        }
    }

    #[test]
    fn power_is_never_kept_beyond_the_stake_that_is_still_locked() {
        // Key 1's stake is gone completely (unbonded and withdrawn).
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100), (5, 100)]);
        let first = pick(&r, &[], 10);
        r.begin_unbond(&key(1), 100, 0).unwrap();
        r.release_matured(1);
        assert_eq!(r.get(&key(1)).and_then(|e| e.locked()).unwrap_or(0), 0);
        let second = pick(&r, &first.members, 10);
        assert_eq!(
            power_of(&second, 1),
            0,
            "no stake, no power, whatever the budget"
        );
        assert_eq!(second.members.len(), 4);
    }

    #[test]
    fn a_banned_or_jailed_member_still_goes_at_once_even_past_the_budget() {
        let mut r = registry_of(&[(1, 100), (2, 100), (3, 100), (4, 100), (5, 100), (6, 100)]);
        let first = pick(&r, &[], 10);
        for n in 1..=3 {
            r.ban(&key(n)).unwrap();
        }
        let second = pick(&r, &first.members, 10);
        assert_eq!(keys_of(&second), vec![4, 5, 6]);
    }

    #[test]
    fn no_epoch_with_honest_exits_loses_more_than_a_third_of_the_power() {
        // Random exits and top-ups over many epochs: the total never falls by
        // more than a third from one epoch to the next, and never to nothing.
        let mut rng = 12345u64;
        let mut next = |m: u64| {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (rng >> 33) % m
        };
        for _trial in 0..30 {
            let stakes: Vec<(u8, Amount)> =
                (1..=8u8).map(|n| (n, 50 + next(200) as Amount)).collect();
            let mut r = registry_of(&stakes);
            let mut set = pick(&r, &[], 20);
            for _epoch in 0..40 {
                let who = 1 + next(8) as u8;
                if next(2) == 0 {
                    if let Some(e) = r.get(&key(who)) {
                        let b = e.bonded;
                        if b > 0 {
                            let _ = r.begin_unbond(&key(who), 1 + (next(b as u64) as Amount), 999);
                        }
                    }
                } else {
                    let _ = r.bond(
                        &key(who),
                        &[who; KEM_PUBKEY_LEN],
                        1 + next(150) as Amount,
                        1,
                    );
                }
                let before = set.total_power();
                let after = pick(&r, &set.members, 20);
                assert!(after.members.len() >= 4.min(set.members.len()));
                assert!(
                    after.total_power() >= before - before / 3 - 1,
                    "fell from {before} to {} in one epoch",
                    after.total_power()
                );
                set = after;
            }
        }
    }

    #[test]
    fn a_set_with_no_one_left_is_rebuilt_without_the_limit() {
        let r = registry_of(&[(1, 100), (2, 100)]);
        let first = pick(&r, &[], 10);
        let mut r2 = r.clone();
        r2.jail(&key(1), 10).unwrap();
        r2.jail(&key(2), 10).unwrap();
        r2.bond(&key(3), &[3; KEM_PUBKEY_LEN], 500, 1).unwrap();
        r2.bond(&key(4), &[4; KEM_PUBKEY_LEN], 500, 1).unwrap();
        let next = pick(&r2, &first.members, 10);
        assert_eq!(
            keys_of(&next),
            vec![3, 4],
            "the chain must not end up empty"
        );
    }

    #[test]
    fn a_set_round_trips_and_refuses_bad_encodings() {
        let r = registry_of(&[(1, 10), (2, 20)]);
        let set = pick(&r, &[], 10);
        let mut bytes = Vec::new();
        set.encode(&mut bytes);
        let (decoded, used) = ActiveSet::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, set);
        assert_eq!(set.position_of(&key(2)), Some(1));
        assert_eq!(set.position_of(&key(7)), None);

        let mut unordered = Vec::new();
        1u64.encode(&mut unordered);
        2u32.encode(&mut unordered);
        for n in [2u8, 1] {
            key(n).encode(&mut unordered);
            10u128.encode(&mut unordered);
        }
        assert!(ActiveSet::decode(&unordered).is_err());

        let mut huge = Vec::new();
        1u64.encode(&mut huge);
        u32::MAX.encode(&mut huge);
        assert!(ActiveSet::decode(&huge).is_err());
    }
}
