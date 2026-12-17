//! Which validators took part in a decision, as a bit per validator.
//!
//! A single byte only describes eight validators. This grows with the set:
//! `ceil(n / 8)` bytes for `n` validators, bit `i` for validator `i`.
//!
//! There is exactly one valid encoding for a given set of validators: the right
//! length, and no bits beyond the last validator. Two byte strings that mean the
//! same set must not both be accepted, or a proposer could change a block's
//! bytes without changing what it says.

use crate::codec::{Decode, Encode};
use crate::error::CoreError;

/// Largest bitmap a decoder will accept (8192 validators). It only bounds
/// allocation; the exact length is checked against the real validator count.
const MAX_BITMAP_BYTES: usize = 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatorBitmap(Vec<u8>);

impl ValidatorBitmap {
    /// A bitmap with no validators marked, sized for `validator_count`.
    pub fn empty(validator_count: usize) -> Self {
        Self(vec![0; validator_count.div_ceil(8)])
    }

    /// Mark validator `id`. Returns false (and changes nothing) if `id` does not
    /// fit in this bitmap.
    pub fn set(&mut self, id: usize) -> bool {
        match self.0.get_mut(id / 8) {
            Some(byte) => {
                *byte |= 1 << (id % 8);
                true
            }
            None => false,
        }
    }

    pub fn clear(&mut self, id: usize) {
        if let Some(byte) = self.0.get_mut(id / 8) {
            *byte &= !(1 << (id % 8));
        }
    }

    pub fn contains(&self, id: usize) -> bool {
        self.0
            .get(id / 8)
            .is_some_and(|byte| byte & (1 << (id % 8)) != 0)
    }

    pub fn count_ones(&self) -> usize {
        self.0.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// The marked validators, lowest id first.
    pub fn ids(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len() * 8).filter(|id| self.contains(*id))
    }

    /// True when this is the one valid encoding for a set of `validator_count`
    /// validators: the right length and nothing set past the last validator.
    pub fn is_canonical_for(&self, validator_count: usize) -> bool {
        if self.0.len() != validator_count.div_ceil(8) {
            return false;
        }
        let spare_bits = self.0.len() * 8 - validator_count;
        match self.0.last() {
            Some(last) if spare_bits > 0 => last >> (8 - spare_bits) == 0,
            _ => true,
        }
    }
}

/// Tests and fixtures written for the four-validator chain use a single byte.
impl From<u8> for ValidatorBitmap {
    fn from(mask: u8) -> Self {
        Self(vec![mask])
    }
}

impl Encode for ValidatorBitmap {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.0.len() as u32).encode(out);
        out.extend_from_slice(&self.0);
    }
}

impl Decode for ValidatorBitmap {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (len, off) = u32::decode(buf)?;
        let len = len as usize;
        if len > MAX_BITMAP_BYTES {
            return Err(CoreError::InvalidEncoding);
        }
        let bytes = buf
            .get(off..off + len)
            .ok_or(CoreError::BufferTooShort)?
            .to_vec();
        Ok((Self(bytes), off + len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_and_reads_back_validators_across_byte_boundaries() {
        let mut map = ValidatorBitmap::empty(100);
        for id in [0, 7, 8, 63, 99] {
            assert!(map.set(id));
        }
        assert!(!map.set(104), "a bit past the last byte is refused");
        assert_eq!(map.ids().take(5).collect::<Vec<_>>(), vec![0, 7, 8, 63, 99]);
        assert!(map.contains(63) && !map.contains(62));
    }

    #[test]
    fn only_one_encoding_is_canonical_for_a_given_count() {
        let mut ok = ValidatorBitmap::empty(4);
        ok.set(3);
        assert!(ok.is_canonical_for(4));

        // A stray bit beyond validator 3, or the wrong length, is not canonical.
        assert!(!ValidatorBitmap::from(0b0001_0000).is_canonical_for(4));
        assert!(!ValidatorBitmap(vec![0, 0]).is_canonical_for(4));
        assert!(!ValidatorBitmap::default().is_canonical_for(4));
        // Exactly eight validators leave no spare bits to check.
        assert!(ValidatorBitmap::from(0xFF).is_canonical_for(8));
    }

    #[test]
    fn round_trips_and_rejects_oversized_or_truncated_input() {
        let mut map = ValidatorBitmap::empty(20);
        map.set(19);
        let mut buf = Vec::new();
        map.encode(&mut buf);
        let (decoded, used) = ValidatorBitmap::decode(&buf).unwrap();
        assert_eq!((decoded, used), (map, buf.len()));

        assert!(ValidatorBitmap::decode(&buf[..buf.len() - 1]).is_err());
        let mut huge = Vec::new();
        ((MAX_BITMAP_BYTES + 1) as u32).encode(&mut huge);
        assert!(ValidatorBitmap::decode(&huge).is_err());
    }

    #[test]
    fn counts_set_bits() {
        let mut map = ValidatorBitmap::empty(16);
        map.set(1);
        map.set(9);
        map.set(15);
        assert_eq!(map.count_ones(), 3);
    }
}
