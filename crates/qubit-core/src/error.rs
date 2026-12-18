#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidEncoding,
    /// The node's pending-transaction pool turned the transaction away (full,
    /// or the sender already has its share). Says nothing about the transaction
    /// itself, which may be fine to send again later.
    MempoolRefused(&'static str),
    InvalidSignature,
    InvalidValidator {
        id: u8,
    },
    InvalidNonce {
        expected: u64,
        got: u64,
    },
    InsufficientBalance {
        have: crate::account::Amount,
        need: crate::account::Amount,
    },
    /// The sender's fee cap does not cover the base fee in force.
    FeeCapBelowBaseFee {
        base_fee: crate::account::Amount,
        fee_cap: crate::account::Amount,
    },
    /// A fee was set on a transaction under a protocol version that has none.
    FeesNotActive,
    BufferTooShort,
    /// An amount or counter would pass its maximum. Release builds wrap on
    /// overflow, which would silently create or destroy coins, so it is an error.
    Overflow,
    InvalidEvidence(String),
    InvalidStateRoot {
        expected: [u8; 32],
        got: [u8; 32],
    },
    EvidenceReplay {
        hash: [u8; 32],
    },
    TooManyTransactions {
        max: usize,
        got: usize,
    },
    TooMuchEvidence {
        max: usize,
        got: usize,
    },
    InvalidCommitCertificate(String),
    /// The block was built under a different protocol version than the one the
    /// schedule assigns to its height.
    WrongProtocolVersion {
        height: u64,
        expected: u32,
        got: u32,
    },
    /// The chain has reached a protocol version this build does not implement.
    /// The node must stop and be upgraded rather than guess at the new rules.
    UpgradeRequired {
        height: u64,
        version: u32,
    },
    /// A persisted snapshot was written with a schema version this build does
    /// not understand. Fail loudly rather than misinterpret bytes (migration hook).
    UnsupportedSchema {
        found: u32,
        supported: u32,
    },
    /// A staking transaction or registry operation was refused.
    Staking(crate::registry::StakingError),
    /// Key file or validator-set configuration error.
    KeyFile {
        path: String,
        reason: String,
    },
}
