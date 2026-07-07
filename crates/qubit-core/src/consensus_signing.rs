//! Vote/proposal signing domains used by evidence verification.

use crate::codec::Encode;
use crate::consensus_vote::Vote;

const VOTE_DOMAIN: &[u8] = b"qubit/vote/v1";

pub fn vote_signing_bytes(vote: &Vote) -> Vec<u8> {
    let mut out = Vec::with_capacity(VOTE_DOMAIN.len() + 64);
    out.extend_from_slice(VOTE_DOMAIN);
    vote.encode(&mut out);
    out
}

pub fn verify_signed_vote(vote: &Vote, signature: &[u8; qubit_crypto::DSA_SIG_LEN]) -> bool {
    crate::validator_keys::verify_validator_signature(
        vote.validator,
        &vote_signing_bytes(vote),
        signature,
    )
}
