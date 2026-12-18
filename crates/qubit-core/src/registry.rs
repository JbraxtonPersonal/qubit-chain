//! The validator registry: every key that has bonded stake, whether or not it
//! is in the active set right now.
//!
//! A validator is identified by its public key, which never changes. The
//! numbered positions consensus uses today are a different thing: they only
//! exist for the members of one epoch's active set. Keeping the registry keyed
//! by public key is what lets validators join and leave without renumbering
//! anyone, and it is what lets an old certificate be checked against the set
//! that signed it.
//!
//! This module only holds and changes registry data. Moving coins between
//! accounts and the registry, and deciding who is active, happen in the state
//! machine. Every rule here is checked before anything is changed, so a
//! refused operation leaves the registry exactly as it was.

use std::collections::BTreeMap;

use qubit_crypto::{DSA_PUBKEY_LEN, KEM_PUBKEY_LEN};

use crate::account::Amount;
use crate::codec::{checked_list_len, Decode, Encode};
use crate::error::CoreError;
use crate::fees::FeeParams;
use crate::minting::MintParams;
use crate::vesting::StakeVest;

/// A validator's identity: its ML-DSA public key.
pub type ValidatorKey = [u8; DSA_PUBKEY_LEN];

/// How many separate withdrawals one validator can have in flight. Bounds the
/// state a single key can occupy.
pub const MAX_UNBONDING_ENTRIES: usize = 16;

/// Protocol numbers for staking. They are constants of the rule set, not state:
/// changing one means a new protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakingParams {
    /// How long withdrawn stake stays locked and slashable, in blocks.
    pub unbonding_blocks: u64,
    /// The minimum bond is current supply divided by this.
    pub min_bond_divisor: Amount,
    /// Blocks between recomputations of the active set.
    pub epoch_blocks: u64,
    /// Most validators in the active set.
    pub max_active: usize,
    /// The per-validator cap on voting power applies once the active set has
    /// at least this many members. Below it a cap cannot be met.
    pub cap_min_validators: usize,
    /// The cap, in basis points of total voting power.
    pub cap_bps: u64,
    /// Share of a validator's locked stake burned for double-signing, in
    /// basis points. The key is banned as well.
    pub equivocation_slash_bps: u64,
    /// How many new coins each epoch mints for stakers.
    pub mint: MintParams,
    /// Transaction fees: the flat minimum, and how the base fee follows demand.
    pub fee: FeeParams,
}

impl StakingParams {
    /// Every number of the rule set in a fixed order, for the chain id. A node
    /// running different numbers would compute different state, so the numbers
    /// are part of what identifies a network.
    pub fn commitment_bytes(&self, out: &mut Vec<u8>) {
        self.unbonding_blocks.encode(out);
        self.min_bond_divisor.encode(out);
        self.epoch_blocks.encode(out);
        (self.max_active as u64).encode(out);
        (self.cap_min_validators as u64).encode(out);
        self.cap_bps.encode(out);
        self.equivocation_slash_bps.encode(out);
        let m = &self.mint;
        for v in [
            m.issuance_min_bps,
            m.issuance_max_bps,
            m.blocks_per_year,
            m.target_start_bps,
            m.target_end_bps,
            m.target_ramp_bps_per_year,
        ] {
            v.encode(out);
        }
        self.fee.min_base_fee.encode(out);
        self.fee.change_denominator.encode(out);
        self.fee.target_txs.encode(out);
    }

    /// 21 days of blocks, assuming a 6 second block, and a floor of 0.001% of
    /// supply. The block time is a placeholder until it is measured on a real
    /// network; the period is meant to be 21 days, so this number follows it.
    pub const MAINLINE: StakingParams = StakingParams {
        unbonding_blocks: 21 * 24 * 60 * 10,
        min_bond_divisor: 100_000,
        epoch_blocks: 1_000,
        max_active: 100,
        cap_min_validators: 10,
        cap_bps: 2_000,
        equivocation_slash_bps: 500,
        mint: MintParams::MAINLINE,
        fee: FeeParams::MAINLINE,
    };

    /// The smallest stake a new validator may register with. Never below 1, so
    /// a tiny test supply cannot make a zero bond acceptable.
    pub fn min_bond(&self, supply: Amount) -> Amount {
        (supply / self.min_bond_divisor).max(1)
    }
}

impl Encode for StakingParams {
    fn encode(&self, out: &mut Vec<u8>) {
        self.unbonding_blocks.encode(out);
        self.min_bond_divisor.encode(out);
        self.epoch_blocks.encode(out);
        (self.max_active as u32).encode(out);
        (self.cap_min_validators as u32).encode(out);
        self.cap_bps.encode(out);
        self.equivocation_slash_bps.encode(out);
        self.mint.encode(out);
        self.fee.encode(out);
    }
}

impl Decode for StakingParams {
    /// Refuses numbers the rules cannot run on: a zero epoch would divide by
    /// zero at every block, shares above 100% would underflow a stake.
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (unbonding_blocks, mut off) = u64::decode(buf)?;
        let (min_bond_divisor, n) = Amount::decode(&buf[off..])?;
        off += n;
        let (epoch_blocks, n) = u64::decode(&buf[off..])?;
        off += n;
        let (max_active, n) = u32::decode(&buf[off..])?;
        off += n;
        let (cap_min_validators, n) = u32::decode(&buf[off..])?;
        off += n;
        let (cap_bps, n) = u64::decode(&buf[off..])?;
        off += n;
        let (equivocation_slash_bps, n) = u64::decode(&buf[off..])?;
        off += n;
        let (mint, n) = MintParams::decode(&buf[off..])?;
        off += n;
        let (fee, n) = FeeParams::decode(&buf[off..])?;
        off += n;
        let params = StakingParams {
            unbonding_blocks,
            min_bond_divisor,
            epoch_blocks,
            max_active: max_active as usize,
            cap_min_validators: cap_min_validators as usize,
            cap_bps,
            equivocation_slash_bps,
            mint,
            fee,
        };
        params.validate()?;
        Ok((params, off))
    }
}

impl StakingParams {
    /// Whether the rules can run on these numbers at all.
    pub fn validate(&self) -> Result<(), CoreError> {
        let ok = self.unbonding_blocks >= 1
            && self.min_bond_divisor >= 1
            && self.epoch_blocks >= 1
            && self.max_active >= 1
            && self.max_active < crate::validator::MAX_VALIDATORS
            && self.cap_min_validators >= 1
            && (1..=10_000).contains(&self.cap_bps)
            && self.equivocation_slash_bps <= 10_000;
        if ok {
            self.mint.validate()?;
            self.fee.validate()
        } else {
            Err(CoreError::InvalidEncoding)
        }
    }
}

impl Default for StakingParams {
    fn default() -> Self {
        Self::MAINLINE
    }
}

/// Where a validator stands. A validator that has asked to leave is not a
/// separate status: it is one whose bond has dropped to nothing while
/// withdrawals are still in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidatorStatus {
    /// Bonded, but not in the active set.
    Pending,
    /// In the active set: votes, proposes and earns.
    Active,
    /// Removed for downtime. Stake stays bonded and slashable.
    Jailed,
}

/// Why a staking operation was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakingError {
    /// Staking transactions only exist from the protocol version that
    /// introduces them.
    NotActiveYet {
        needs_version: u32,
        at_version: u32,
    },
    ZeroAmount,
    BelowMinimumBond {
        min: Amount,
        got: Amount,
    },
    UnknownValidator,
    /// The key double-signed and can never validate again.
    Banned,
    /// A top-up must use the transport key already registered.
    KeyMismatch,
    ExceedsBond {
        have: Amount,
        asked: Amount,
    },
    /// The rest of the bond is under a lock that has not lifted yet.
    StillLocked {
        withdrawable: Amount,
        asked: Amount,
    },
    TooManyUnbondings,
    NotJailed,
    JailNotOver {
        until: u64,
    },
}

/// Stake that has been withdrawn but not yet returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnbondingEntry {
    pub amount: Amount,
    /// The first block at which the coins go back to the account.
    pub release_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    /// Key peers use to open an encrypted connection to this validator.
    pub kem_key: [u8; KEM_PUBKEY_LEN],
    /// Stake that counts toward weight. Stake being withdrawn is not in here.
    pub bonded: Amount,
    pub status: ValidatorStatus,
    /// Meaningful only while jailed: the first height it may ask to rejoin.
    pub jailed_until: u64,
    pub banned: bool,
    /// Blocks in the current epoch whose commit this validator, as a member of
    /// the active set, did not sign. Zero for everyone else.
    pub missed_blocks: u32,
    /// Kept in order of release height, at most one entry per height.
    pub unbonding: Vec<UnbondingEntry>,
    /// A lock on part of the bond that lifts on a schedule. Set only at
    /// genesis, for stake that votes while it cannot yet be withdrawn.
    pub vest: Option<StakeVest>,
}

impl RegistryEntry {
    /// Everything this validator has locked: counting toward weight, or on its
    /// way back. Both are slashable.
    pub fn locked(&self) -> Option<Amount> {
        self.unbonding
            .iter()
            .try_fold(self.bonded, |acc, u| acc.checked_add(u.amount))
    }

    fn is_empty(&self) -> bool {
        self.bonded == 0 && self.unbonding.is_empty() && !self.banned
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registry {
    // Ordered by key, so iteration, the state root and the snapshot all see
    // the same order on every node.
    entries: BTreeMap<ValidatorKey, RegistryEntry>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &ValidatorKey) -> Option<&RegistryEntry> {
        self.entries.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ValidatorKey, &RegistryEntry)> {
        self.entries.iter()
    }

    /// All coins held by the registry, bonded or unbonding. `None` if the sum
    /// does not fit, which a valid state never produces.
    pub fn total_locked(&self) -> Option<Amount> {
        self.entries
            .values()
            .try_fold(0 as Amount, |acc, e| acc.checked_add(e.locked()?))
    }

    /// Register a validator at genesis whose stake votes from the start but
    /// cannot be withdrawn until `vest` lifts. The key must be new.
    pub fn bond_locked(
        &mut self,
        key: &ValidatorKey,
        kem_key: &[u8; KEM_PUBKEY_LEN],
        amount: Amount,
        vest: StakeVest,
    ) -> Result<(), CoreError> {
        vest.validate()?;
        if self.entries.contains_key(key) {
            return Err(StakingError::KeyMismatch.into());
        }
        self.bond(key, kem_key, amount, 1)?;
        self.entries.get_mut(key).expect("just bonded").vest = Some(vest);
        Ok(())
    }

    /// How much of a validator's bond can be withdrawn at `height`: all of it,
    /// less whatever is still under a lock. Slashing can leave the locked part
    /// larger than the bond, in which case nothing can be withdrawn.
    pub fn withdrawable(&self, key: &ValidatorKey, height: u64) -> Amount {
        self.entries.get(key).map_or(0, |e| {
            let locked = e.vest.map_or(0, |v| v.locked_at(height));
            e.bonded.saturating_sub(locked)
        })
    }

    /// Whether `bond` would succeed, without changing anything.
    pub fn check_bond(
        &self,
        key: &ValidatorKey,
        kem_key: &[u8; KEM_PUBKEY_LEN],
        amount: Amount,
        min_bond: Amount,
    ) -> Result<(), CoreError> {
        if amount == 0 {
            return Err(StakingError::ZeroAmount.into());
        }
        match self.entries.get(key) {
            None => {
                if amount < min_bond {
                    return Err(StakingError::BelowMinimumBond {
                        min: min_bond,
                        got: amount,
                    }
                    .into());
                }
            }
            Some(entry) => {
                if entry.banned {
                    return Err(StakingError::Banned.into());
                }
                if &entry.kem_key != kem_key {
                    return Err(StakingError::KeyMismatch.into());
                }
                // Only the total has to fit; the lock check keeps the sum of
                // everything the registry holds representable.
                entry
                    .locked()
                    .and_then(|l| l.checked_add(amount))
                    .ok_or(CoreError::Overflow)?;
            }
        }
        Ok(())
    }

    /// Register a new validator or add to an existing one's stake. A new key
    /// must bring at least `min_bond`; a top-up may be any amount.
    pub fn bond(
        &mut self,
        key: &ValidatorKey,
        kem_key: &[u8; KEM_PUBKEY_LEN],
        amount: Amount,
        min_bond: Amount,
    ) -> Result<(), CoreError> {
        self.check_bond(key, kem_key, amount, min_bond)?;
        match self.entries.get_mut(key) {
            Some(entry) => entry.bonded += amount, // fits: checked above
            None => {
                self.entries.insert(
                    *key,
                    RegistryEntry {
                        kem_key: *kem_key,
                        bonded: amount,
                        status: ValidatorStatus::Pending,
                        jailed_until: 0,
                        banned: false,
                        missed_blocks: 0,
                        unbonding: Vec::new(),
                        vest: None,
                    },
                );
            }
        }
        Ok(())
    }

    /// Whether `begin_unbond` would succeed, without changing anything.
    pub fn check_begin_unbond(
        &self,
        key: &ValidatorKey,
        amount: Amount,
        release_height: u64,
    ) -> Result<(), CoreError> {
        if amount == 0 {
            return Err(StakingError::ZeroAmount.into());
        }
        let entry = self
            .entries
            .get(key)
            .ok_or(StakingError::UnknownValidator)?;
        if amount > entry.bonded {
            return Err(StakingError::ExceedsBond {
                have: entry.bonded,
                asked: amount,
            }
            .into());
        }
        // Two withdrawals in one block share a release height and merge, so
        // they do not use up a slot.
        let merges = entry
            .unbonding
            .iter()
            .any(|u| u.release_height == release_height);
        if !merges && entry.unbonding.len() >= MAX_UNBONDING_ENTRIES {
            return Err(StakingError::TooManyUnbondings.into());
        }
        Ok(())
    }

    /// Move `amount` of bonded stake into a withdrawal that releases at
    /// `release_height`. The coins stay locked, and slashable, until then.
    pub fn begin_unbond(
        &mut self,
        key: &ValidatorKey,
        amount: Amount,
        release_height: u64,
    ) -> Result<(), CoreError> {
        self.check_begin_unbond(key, amount, release_height)?;
        let entry = self.entries.get_mut(key).expect("checked");
        entry.bonded -= amount;
        match entry
            .unbonding
            .iter_mut()
            .find(|u| u.release_height == release_height)
        {
            // Cannot overflow: the sum of bonded and unbonding was unchanged.
            Some(existing) => existing.amount += amount,
            None => {
                entry.unbonding.push(UnbondingEntry {
                    amount,
                    release_height,
                });
                entry.unbonding.sort_by_key(|u| u.release_height);
            }
        }
        if entry.is_empty() {
            self.entries.remove(key);
        }
        Ok(())
    }

    /// Whether `unjail` would succeed at `height`, without changing anything.
    pub fn check_unjail(&self, key: &ValidatorKey, height: u64) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get(key)
            .ok_or(StakingError::UnknownValidator)?;
        if entry.banned {
            return Err(StakingError::Banned.into());
        }
        if entry.status != ValidatorStatus::Jailed {
            return Err(StakingError::NotJailed.into());
        }
        if height < entry.jailed_until {
            return Err(StakingError::JailNotOver {
                until: entry.jailed_until,
            }
            .into());
        }
        Ok(())
    }

    /// Let a jailed validator back in. It returns as Pending and has to be
    /// picked up at the next epoch boundary like any other candidate.
    pub fn unjail(&mut self, key: &ValidatorKey, height: u64) -> Result<(), CoreError> {
        self.check_unjail(key, height)?;
        let entry = self.entries.get_mut(key).expect("checked");
        entry.status = ValidatorStatus::Pending;
        entry.jailed_until = 0;
        Ok(())
    }

    /// Jail a validator until `until`. Used by downtime slashing.
    pub fn jail(&mut self, key: &ValidatorKey, until: u64) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get_mut(key)
            .ok_or(StakingError::UnknownValidator)?;
        entry.status = ValidatorStatus::Jailed;
        entry.jailed_until = until;
        Ok(())
    }

    /// Ban a key for good. Used by equivocation slashing. The entry stays even
    /// when its stake is gone, so the key cannot register again.
    pub fn ban(&mut self, key: &ValidatorKey) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get_mut(key)
            .ok_or(StakingError::UnknownValidator)?;
        entry.banned = true;
        Ok(())
    }

    /// Burn `bps` basis points (hundredths of a percent) of everything this
    /// key has locked, bonded and unbonding alike, so leaving does not escape
    /// the penalty. Returns how much was burned. Rounds down per piece.
    pub fn slash(&mut self, key: &ValidatorKey, bps: u64) -> Result<Amount, CoreError> {
        let entry = self
            .entries
            .get_mut(key)
            .ok_or(StakingError::UnknownValidator)?;
        let mut burned = take_bps(&mut entry.bonded, bps);
        for u in entry.unbonding.iter_mut() {
            burned += take_bps(&mut u.amount, bps);
        }
        // An entry with nothing in it could never be released, and the
        // encoding refuses it.
        entry.unbonding.retain(|u| u.amount > 0);
        Ok(burned)
    }

    /// Count one block this active member did not sign.
    pub fn note_missed(&mut self, key: &ValidatorKey) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.missed_blocks = entry.missed_blocks.saturating_add(1);
        }
    }

    /// Start a new counting window for everyone.
    pub fn reset_missed(&mut self) {
        for entry in self.entries.values_mut() {
            entry.missed_blocks = 0;
        }
    }

    /// Record who is in the active set: members become Active, everyone else
    /// who is not jailed goes back to Pending. A jailed validator stays jailed.
    pub fn refresh_statuses(&mut self, is_active: impl Fn(&ValidatorKey) -> bool) {
        for (key, entry) in self.entries.iter_mut() {
            if entry.status == ValidatorStatus::Jailed {
                continue;
            }
            entry.status = if is_active(key) {
                ValidatorStatus::Active
            } else {
                ValidatorStatus::Pending
            };
        }
    }

    /// Take out every withdrawal whose release height has been reached and
    /// return what is owed, in key order. The caller credits the accounts.
    pub fn release_matured(&mut self, height: u64) -> Vec<(ValidatorKey, Amount)> {
        let mut owed = Vec::new();
        for (key, entry) in self.entries.iter_mut() {
            let mut total: Amount = 0;
            entry.unbonding.retain(|u| {
                if u.release_height <= height {
                    // Cannot overflow: these are part of a sum already known to fit.
                    total += u.amount;
                    false
                } else {
                    true
                }
            });
            if total > 0 {
                owed.push((*key, total));
            }
        }
        self.entries.retain(|_, e| !e.is_empty());
        owed
    }
}

/// Remove `bps` basis points of `amount` and return what was removed.
fn take_bps(amount: &mut Amount, bps: u64) -> Amount {
    let bps = Amount::from(bps.min(10_000));
    let cut = (*amount / 10_000) * bps + (*amount % 10_000) * bps / 10_000;
    *amount -= cut;
    cut
}

impl From<StakingError> for CoreError {
    fn from(e: StakingError) -> Self {
        CoreError::Staking(e)
    }
}

impl Encode for ValidatorStatus {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            ValidatorStatus::Pending => 0u8,
            ValidatorStatus::Active => 1u8,
            ValidatorStatus::Jailed => 2u8,
        }
        .encode(out);
    }
}

impl Decode for ValidatorStatus {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (tag, n) = u8::decode(buf)?;
        let status = match tag {
            0 => ValidatorStatus::Pending,
            1 => ValidatorStatus::Active,
            2 => ValidatorStatus::Jailed,
            _ => return Err(CoreError::InvalidEncoding),
        };
        Ok((status, n))
    }
}

impl Encode for RegistryEntry {
    fn encode(&self, out: &mut Vec<u8>) {
        self.kem_key.encode(out);
        self.bonded.encode(out);
        self.status.encode(out);
        self.jailed_until.encode(out);
        u8::from(self.banned).encode(out);
        self.missed_blocks.encode(out);
        (self.unbonding.len() as u32).encode(out);
        for u in &self.unbonding {
            u.amount.encode(out);
            u.release_height.encode(out);
        }
        match &self.vest {
            None => 0u8.encode(out),
            Some(v) => {
                1u8.encode(out);
                v.encode(out);
            }
        }
    }
}

impl Decode for RegistryEntry {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (kem_key, mut off) = <[u8; KEM_PUBKEY_LEN]>::decode(buf)?;
        let (bonded, n) = Amount::decode(&buf[off..])?;
        off += n;
        let (status, n) = ValidatorStatus::decode(&buf[off..])?;
        off += n;
        let (jailed_until, n) = u64::decode(&buf[off..])?;
        off += n;
        let (banned, n) = u8::decode(&buf[off..])?;
        off += n;
        if banned > 1 {
            return Err(CoreError::InvalidEncoding);
        }
        let (missed_blocks, n) = u32::decode(&buf[off..])?;
        off += n;
        let (count, n) = u32::decode(&buf[off..])?;
        off += n;
        if count as usize > MAX_UNBONDING_ENTRIES {
            return Err(CoreError::InvalidEncoding);
        }
        let mut unbonding = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let (amount, n) = Amount::decode(&buf[off..])?;
            off += n;
            let (release_height, n) = u64::decode(&buf[off..])?;
            off += n;
            // A zero entry could never be released usefully, and entries must
            // be strictly ordered so there is one encoding per state.
            if amount == 0
                || unbonding
                    .last()
                    .is_some_and(|l: &UnbondingEntry| l.release_height >= release_height)
            {
                return Err(CoreError::InvalidEncoding);
            }
            unbonding.push(UnbondingEntry {
                amount,
                release_height,
            });
        }
        let (has_vest, n) = u8::decode(&buf[off..])?;
        off += n;
        let vest = match has_vest {
            0 => None,
            1 => {
                let (v, n) = StakeVest::decode(&buf[off..])?;
                off += n;
                Some(v)
            }
            _ => return Err(CoreError::InvalidEncoding),
        };
        let entry = RegistryEntry {
            kem_key,
            bonded,
            status,
            jailed_until,
            banned: banned == 1,
            missed_blocks,
            unbonding,
            vest,
        };
        // The coins a validator holds have to be a number that fits.
        entry.locked().ok_or(CoreError::InvalidEncoding)?;
        Ok((entry, off))
    }
}

impl Encode for Registry {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.entries.len() as u32).encode(out);
        for (key, entry) in &self.entries {
            key.encode(out);
            entry.encode(out);
        }
    }
}

impl Decode for Registry {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (count, mut off) = u32::decode(buf)?;
        let (count, _) = checked_list_len(count, buf.len() - off)?;
        let mut entries = BTreeMap::new();
        let mut previous: Option<ValidatorKey> = None;
        for _ in 0..count {
            let (key, n) = <ValidatorKey>::decode(&buf[off..])?;
            off += n;
            // Strictly increasing keys: one encoding per registry, and no
            // duplicate that a later entry could silently overwrite.
            if previous.is_some_and(|p| p >= key) {
                return Err(CoreError::InvalidEncoding);
            }
            previous = Some(key);
            let (entry, n) = RegistryEntry::decode(&buf[off..])?;
            off += n;
            entries.insert(key, entry);
        }
        let registry = Registry { entries };
        registry.total_locked().ok_or(CoreError::InvalidEncoding)?;
        Ok((registry, off))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> ValidatorKey {
        [n; DSA_PUBKEY_LEN]
    }

    fn kem(n: u8) -> [u8; KEM_PUBKEY_LEN] {
        [n; KEM_PUBKEY_LEN]
    }

    fn bonded_registry() -> Registry {
        let mut r = Registry::new();
        r.bond(&key(1), &kem(1), 1_000, 100).unwrap();
        r
    }

    #[test]
    fn a_new_validator_must_meet_the_minimum_and_starts_pending() {
        let mut r = Registry::new();
        assert_eq!(
            r.bond(&key(1), &kem(1), 99, 100),
            Err(StakingError::BelowMinimumBond { min: 100, got: 99 }.into())
        );
        assert!(r.is_empty(), "a refused bond leaves nothing behind");
        r.bond(&key(1), &kem(1), 100, 100).unwrap();
        let e = r.get(&key(1)).unwrap();
        assert_eq!(e.bonded, 100);
        assert_eq!(e.status, ValidatorStatus::Pending);
    }

    #[test]
    fn a_zero_amount_is_refused_everywhere() {
        let mut r = bonded_registry();
        assert_eq!(
            r.bond(&key(1), &kem(1), 0, 100),
            Err(StakingError::ZeroAmount.into())
        );
        assert_eq!(
            r.begin_unbond(&key(1), 0, 10),
            Err(StakingError::ZeroAmount.into())
        );
    }

    #[test]
    fn a_top_up_may_be_small_but_must_keep_the_same_transport_key() {
        let mut r = bonded_registry();
        r.bond(&key(1), &kem(1), 1, 100).unwrap();
        assert_eq!(r.get(&key(1)).unwrap().bonded, 1_001);
        assert_eq!(
            r.bond(&key(1), &kem(2), 1, 100),
            Err(StakingError::KeyMismatch.into())
        );
        assert_eq!(r.get(&key(1)).unwrap().bonded, 1_001);
    }

    #[test]
    fn a_bond_that_would_overflow_is_refused() {
        let mut r = Registry::new();
        r.bond(&key(1), &kem(1), Amount::MAX - 5, 1).unwrap();
        assert_eq!(r.bond(&key(1), &kem(1), 6, 1), Err(CoreError::Overflow));
        assert_eq!(r.get(&key(1)).unwrap().bonded, Amount::MAX - 5);
    }

    #[test]
    fn unbonding_moves_stake_out_of_the_bond_but_keeps_it_locked() {
        let mut r = bonded_registry();
        r.begin_unbond(&key(1), 400, 50).unwrap();
        let e = r.get(&key(1)).unwrap();
        assert_eq!(e.bonded, 600);
        assert_eq!(
            e.locked(),
            Some(1_000),
            "still counted as held and slashable"
        );
        assert_eq!(
            e.unbonding,
            vec![UnbondingEntry {
                amount: 400,
                release_height: 50
            }]
        );
    }

    #[test]
    fn unbonding_more_than_is_bonded_is_refused() {
        let mut r = bonded_registry();
        assert_eq!(
            r.begin_unbond(&key(1), 1_001, 50),
            Err(StakingError::ExceedsBond {
                have: 1_000,
                asked: 1_001
            }
            .into())
        );
        assert_eq!(
            r.begin_unbond(&key(9), 1, 50),
            Err(StakingError::UnknownValidator.into())
        );
    }

    #[test]
    fn two_withdrawals_in_one_block_merge_and_the_number_in_flight_is_capped() {
        let mut r = Registry::new();
        r.bond(&key(1), &kem(1), 1_000_000, 1).unwrap();
        r.begin_unbond(&key(1), 10, 50).unwrap();
        r.begin_unbond(&key(1), 5, 50).unwrap();
        assert_eq!(r.get(&key(1)).unwrap().unbonding.len(), 1);
        assert_eq!(r.get(&key(1)).unwrap().unbonding[0].amount, 15);

        for h in 51..(51 + MAX_UNBONDING_ENTRIES as u64 - 1) {
            r.begin_unbond(&key(1), 1, h).unwrap();
        }
        assert_eq!(
            r.get(&key(1)).unwrap().unbonding.len(),
            MAX_UNBONDING_ENTRIES
        );
        assert_eq!(
            r.begin_unbond(&key(1), 1, 9_999),
            Err(StakingError::TooManyUnbondings.into())
        );
        // A merge into an existing height is still fine when the list is full.
        r.begin_unbond(&key(1), 1, 50).unwrap();
    }

    #[test]
    fn withdrawals_release_only_once_their_height_is_reached_and_in_key_order() {
        let mut r = Registry::new();
        r.bond(&key(2), &kem(2), 1_000, 1).unwrap();
        r.bond(&key(1), &kem(1), 1_000, 1).unwrap();
        r.begin_unbond(&key(2), 100, 50).unwrap();
        r.begin_unbond(&key(1), 200, 50).unwrap();
        r.begin_unbond(&key(1), 300, 80).unwrap();

        assert!(r.release_matured(49).is_empty());
        assert_eq!(
            r.release_matured(50),
            vec![(key(1), 200), (key(2), 100)],
            "ordered by key so every node credits identically"
        );
        assert_eq!(r.release_matured(79), vec![]);
        assert_eq!(r.release_matured(80), vec![(key(1), 300)]);
    }

    #[test]
    fn an_entry_with_nothing_left_is_removed_but_a_banned_one_stays() {
        let mut r = bonded_registry();
        r.begin_unbond(&key(1), 1_000, 50).unwrap();
        assert!(r.get(&key(1)).is_some(), "withdrawal still in flight");
        r.release_matured(50);
        assert!(r.get(&key(1)).is_none());

        let mut r = bonded_registry();
        r.ban(&key(1)).unwrap();
        r.begin_unbond(&key(1), 1_000, 50).unwrap();
        r.release_matured(50);
        assert!(r.get(&key(1)).unwrap().banned, "the ban outlives the stake");
        assert_eq!(
            r.bond(&key(1), &kem(1), 1_000, 1),
            Err(StakingError::Banned.into()),
            "a banned key cannot come back"
        );
    }

    #[test]
    fn unjailing_needs_a_jailed_validator_and_a_finished_sentence() {
        let mut r = bonded_registry();
        assert_eq!(r.unjail(&key(1), 100), Err(StakingError::NotJailed.into()));
        r.jail(&key(1), 100).unwrap();
        assert_eq!(
            r.unjail(&key(1), 99),
            Err(StakingError::JailNotOver { until: 100 }.into())
        );
        r.unjail(&key(1), 100).unwrap();
        let e = r.get(&key(1)).unwrap();
        assert_eq!(e.status, ValidatorStatus::Pending);
        assert_eq!(e.jailed_until, 0);
    }

    #[test]
    fn a_banned_validator_cannot_unjail() {
        let mut r = bonded_registry();
        r.jail(&key(1), 0).unwrap();
        r.ban(&key(1)).unwrap();
        assert_eq!(r.unjail(&key(1), 10), Err(StakingError::Banned.into()));
    }

    #[test]
    fn total_locked_counts_bonded_and_unbonding_stake() {
        let mut r = bonded_registry();
        r.bond(&key(2), &kem(2), 500, 1).unwrap();
        r.begin_unbond(&key(1), 300, 50).unwrap();
        assert_eq!(r.total_locked(), Some(1_500));
    }

    #[test]
    fn the_registry_round_trips_and_has_one_encoding() {
        let mut r = bonded_registry();
        r.bond(&key(3), &kem(3), 700, 1).unwrap();
        r.bond(&key(2), &kem(2), 800, 1).unwrap();
        r.begin_unbond(&key(1), 100, 60).unwrap();
        r.jail(&key(2), 90).unwrap();
        r.ban(&key(3)).unwrap();

        let mut bytes = Vec::new();
        r.encode(&mut bytes);
        let (decoded, used) = Registry::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, r);

        // Built in a different order, same registry, same bytes.
        let mut other = Registry::new();
        other.bond(&key(2), &kem(2), 800, 1).unwrap();
        other.bond(&key(3), &kem(3), 700, 1).unwrap();
        other.bond(&key(1), &kem(1), 1_000, 100).unwrap();
        other.begin_unbond(&key(1), 100, 60).unwrap();
        other.jail(&key(2), 90).unwrap();
        other.ban(&key(3)).unwrap();
        let mut other_bytes = Vec::new();
        other.encode(&mut other_bytes);
        assert_eq!(bytes, other_bytes);
    }

    #[test]
    fn a_decoder_refuses_unordered_keys_bad_flags_and_huge_counts() {
        let mut r = Registry::new();
        r.bond(&key(1), &kem(1), 10, 1).unwrap();
        r.bond(&key(2), &kem(2), 10, 1).unwrap();
        let mut bytes = Vec::new();
        r.encode(&mut bytes);

        // Swap the two entries' order by re-encoding them reversed.
        let mut reversed = Vec::new();
        2u32.encode(&mut reversed);
        for k in [key(2), key(1)] {
            k.encode(&mut reversed);
            r.get(&k).unwrap().encode(&mut reversed);
        }
        assert!(Registry::decode(&reversed).is_err(), "keys out of order");

        let mut duplicated = Vec::new();
        2u32.encode(&mut duplicated);
        for _ in 0..2 {
            key(1).encode(&mut duplicated);
            r.get(&key(1)).unwrap().encode(&mut duplicated);
        }
        assert!(Registry::decode(&duplicated).is_err(), "duplicate key");

        let mut huge = Vec::new();
        u32::MAX.encode(&mut huge);
        assert!(
            Registry::decode(&huge).is_err(),
            "count larger than the data"
        );

        // The banned flag sits after kem key, bonded and status, in the first entry.
        let flag_at = 4 + DSA_PUBKEY_LEN + KEM_PUBKEY_LEN + 16 + 1 + 8;
        let mut bad_flag = bytes.clone();
        bad_flag[flag_at] = 2;
        assert!(
            Registry::decode(&bad_flag).is_err(),
            "banned must be 0 or 1"
        );
    }

    #[test]
    fn a_decoder_refuses_amounts_that_do_not_fit() {
        let mut r = Registry::new();
        r.bond(&key(1), &kem(1), Amount::MAX, 1).unwrap();
        r.bond(&key(2), &kem(2), 1, 1).unwrap();
        let mut bytes = Vec::new();
        r.encode(&mut bytes);
        assert!(
            Registry::decode(&bytes).is_err(),
            "the registry as a whole must hold a number that fits"
        );
    }

    #[test]
    fn the_minimum_bond_follows_supply_and_never_reaches_zero() {
        let p = StakingParams::MAINLINE;
        assert_eq!(
            p.min_bond(1_000_000_000 * 10u128.pow(18)),
            10_000 * 10u128.pow(18)
        );
        assert_eq!(p.min_bond(5), 1);
        assert_eq!(p.min_bond(0), 1);
    }
}
