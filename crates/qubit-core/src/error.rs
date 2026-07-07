#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidEncoding,
    InvalidSignature,
    InvalidValidator { id: u8 },
    InvalidNonce { expected: u64, got: u64 },
    InsufficientBalance { have: u64, need: u64 },
    BufferTooShort,
    InvalidEvidence(String),
    InvalidStateRoot { expected: [u8; 32], got: [u8; 32] },
    EvidenceReplay { hash: [u8; 32] },
    TooMuchEvidence { max: usize, got: usize },
    InvalidCommitCertificate(String),
}
