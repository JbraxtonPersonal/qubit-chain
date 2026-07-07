#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidEncoding,
    InvalidSignature,
    InvalidNonce { expected: u64, got: u64 },
    InsufficientBalance { have: u64, need: u64 },
    BufferTooShort,
}
