//! Vote/proposal signing domains used by evidence verification.
//!
//! Every signature covers the chain id, so a vote signed on one network (a
//! testnet, say) can never be replayed on another, and a validator reusing a key
//! across networks cannot be framed for equivocation by mixing their votes.

use crate::codec::Encode;
use crate::consensus_vote::Vote;
use crate::view::SigningKeys;

const VOTE_DOMAIN: &[u8] = b"qubit/vote/v2";

pub fn vote_signing_bytes(chain_id: &[u8; 32], vote: &Vote) -> Vec<u8> {
    let mut out = Vec::with_capacity(VOTE_DOMAIN.len() + 32 + 64);
    out.extend_from_slice(VOTE_DOMAIN);
    out.extend_from_slice(chain_id);
    vote.encode(&mut out);
    out
}

pub fn verify_signed_vote(
    chain_id: &[u8; 32],
    set: &impl SigningKeys,
    vote: &Vote,
    signature: &[u8; qubit_crypto::DSA_SIG_LEN],
) -> bool {
    let Some(key) = set.signing_key(vote.validator) else {
        return false;
    };
    key.verify(
        &vote_signing_bytes(chain_id, vote),
        &qubit_crypto::DsaSignature(*signature),
    )
}
