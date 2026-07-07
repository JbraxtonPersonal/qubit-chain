use qubit_core::codec::Encode;
use qubit_crypto::{DsaKeypair, DSA_SIG_LEN};

use crate::keys;
use crate::message::{SignedProposal, Vote};
use crate::validator::ValidatorId;

const PROPOSAL_DOMAIN: &[u8] = b"qubit/proposal/v1";
const VOTE_DOMAIN: &[u8] = b"qubit/vote/v1";

pub fn proposal_signing_bytes(
    height: u64,
    round: u32,
    proposer: ValidatorId,
    block_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROPOSAL_DOMAIN.len() + 8 + 4 + 1 + 32);
    out.extend_from_slice(PROPOSAL_DOMAIN);
    height.encode(&mut out);
    round.encode(&mut out);
    proposer.encode(&mut out);
    out.extend_from_slice(block_hash);
    out
}

pub fn vote_signing_bytes(vote: &Vote) -> Vec<u8> {
    let mut out = Vec::with_capacity(VOTE_DOMAIN.len() + 64);
    out.extend_from_slice(VOTE_DOMAIN);
    vote.encode(&mut out);
    out
}

pub fn sign_vote(vote: &Vote, keypair: &DsaKeypair) -> [u8; DSA_SIG_LEN] {
    keypair.sign(&vote_signing_bytes(vote)).0
}

pub fn sign_proposal(
    height: u64,
    round: u32,
    proposer: ValidatorId,
    block_hash: &[u8; 32],
    keypair: &DsaKeypair,
) -> [u8; DSA_SIG_LEN] {
    keypair
        .sign(&proposal_signing_bytes(height, round, proposer, block_hash))
        .0
}

pub fn verify_vote(vote: &Vote, signature: &[u8; DSA_SIG_LEN]) -> bool {
    keys::verify(vote.validator, &vote_signing_bytes(vote), signature)
}

pub fn verify_proposal(signed: &SignedProposal) -> bool {
    signed.block.header.height == signed.height
        && signed.block.header.proposer == signed.proposer
        && keys::verify(
            signed.proposer,
            &proposal_signing_bytes(
                signed.height,
                signed.round,
                signed.proposer,
                &signed.block.hash(),
            ),
            &signed.signature,
        )
}
