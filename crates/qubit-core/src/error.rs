#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidEncoding,
    InvalidSignature,
    InvalidValidator {
        id: u8,
    },
    InvalidNonce {
        expected: u64,
        got: u64,
    },
    InsufficientBalance {
        have: u64,
        need: u64,
    },
    BufferTooShort,
    InvalidEvidence(String),
    InvalidStateRoot {
        expected: [u8; 32],
        got: [u8; 32],
    },
    EvidenceReplay {
        hash: [u8; 32],
    },
    TooMuchEvidence {
        max: usize,
        got: usize,
    },
    InvalidCommitCertificate(String),
    /// A persisted snapshot was written with a schema version this build does
    /// not understand. Fail loudly rather than misinterpret bytes (migration hook).
    UnsupportedSchema {
        found: u32,
        supported: u32,
    },
    /// Key file or validator-set configuration error.
    KeyFile {
        path: String,
        reason: String,
    },
}
