pub const VALIDATOR_COUNT: usize = 4;
/// Minimum votes required for quorum (>2/3 of 4 validators = 3).
pub const QUORUM: usize = 3;

pub type ValidatorId = u8;

#[derive(Clone, Debug)]
pub struct ValidatorSet;

impl ValidatorSet {
    pub fn is_valid(id: ValidatorId) -> bool {
        (id as usize) < VALIDATOR_COUNT
    }

    /// Round-robin proposer selection: `(height + round) % 4`.
    pub fn proposer(height: u64, round: u32) -> ValidatorId {
        ((height + round as u64) % VALIDATOR_COUNT as u64) as ValidatorId
    }

    pub fn all() -> [ValidatorId; VALIDATOR_COUNT] {
        [0, 1, 2, 3]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposer_rotates() {
        assert_eq!(ValidatorSet::proposer(0, 0), 0);
        assert_eq!(ValidatorSet::proposer(0, 1), 1);
        assert_eq!(ValidatorSet::proposer(3, 0), 3);
        assert_eq!(ValidatorSet::proposer(3, 1), 0);
    }
}
