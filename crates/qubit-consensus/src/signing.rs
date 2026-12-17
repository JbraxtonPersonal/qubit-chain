use qubit_core::codec::Encode;
use qubit_core::validator_keys::verify_validator_signature;
use qubit_core::validator_set::ValidatorSetKeys;
use qubit_core::Vote;
use qubit_crypto::{DsaKeypair, DSA_SIG_LEN};

use crate::message::SignedProposal;
use crate::validator::ValidatorId;

const PROPOSAL_DOMAIN: &[u8] = b"qubit/proposal/v2";

pub fn proposal_signing_bytes(
    chain_id: &[u8; 32],
    height: u64,
    round: u32,
    proposer: ValidatorId,
    block_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROPOSAL_DOMAIN.len() + 32 + 8 + 4 + 1 + 32);
    out.extend_from_slice(PROPOSAL_DOMAIN);
    out.extend_from_slice(chain_id);
    height.encode(&mut out);
    round.encode(&mut out);
    proposer.encode(&mut out);
    out.extend_from_slice(block_hash);
    out
}

pub fn vote_signing_bytes(chain_id: &[u8; 32], vote: &Vote) -> Vec<u8> {
    qubit_core::consensus_signing::vote_signing_bytes(chain_id, vote)
}

pub fn sign_vote(chain_id: &[u8; 32], vote: &Vote, keypair: &DsaKeypair) -> [u8; DSA_SIG_LEN] {
    keypair.sign(&vote_signing_bytes(chain_id, vote)).0
}

pub fn sign_proposal(
    chain_id: &[u8; 32],
    height: u64,
    round: u32,
    proposer: ValidatorId,
    block_hash: &[u8; 32],
    keypair: &DsaKeypair,
) -> [u8; DSA_SIG_LEN] {
    keypair
        .sign(&proposal_signing_bytes(
            chain_id, height, round, proposer, block_hash,
        ))
        .0
}

pub fn verify_vote(
    chain_id: &[u8; 32],
    set: &ValidatorSetKeys,
    vote: &Vote,
    signature: &[u8; DSA_SIG_LEN],
) -> bool {
    verify_validator_signature(
        set,
        vote.validator,
        &vote_signing_bytes(chain_id, vote),
        signature,
    )
}

pub fn verify_proposal(
    chain_id: &[u8; 32],
    set: &ValidatorSetKeys,
    signed: &SignedProposal,
) -> bool {
    signed.block.header.height == signed.height
        && signed.block.header.proposer == signed.proposer
        && verify_validator_signature(
            set,
            signed.proposer,
            &proposal_signing_bytes(
                chain_id,
                signed.height,
                signed.round,
                signed.proposer,
                &signed.block.proposal_hash(),
            ),
            &signed.signature,
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_core::validator_keys::validator_keypair;
    use qubit_core::VoteType;

    const CHAIN_A: [u8; 32] = [0xAA; 32];
    const CHAIN_B: [u8; 32] = [0xBB; 32];

    fn vote() -> Vote {
        Vote {
            vote_type: VoteType::Precommit,
            height: 5,
            round: 0,
            block_hash: [7u8; 32],
            validator: 1,
        }
    }

    #[test]
    fn a_vote_signed_for_one_chain_is_rejected_on_another() {
        let set = ValidatorSetKeys::dev_derived();
        let sig = sign_vote(&CHAIN_A, &vote(), &validator_keypair(1));
        assert!(verify_vote(&CHAIN_A, &set, &vote(), &sig));
        assert!(
            !verify_vote(&CHAIN_B, &set, &vote(), &sig),
            "a vote must not be replayable on a different network"
        );
    }

    #[test]
    fn a_proposal_signature_is_bound_to_its_chain() {
        let hash = [3u8; 32];
        let sig = sign_proposal(&CHAIN_A, 5, 0, 1, &hash, &validator_keypair(1));
        assert_ne!(
            proposal_signing_bytes(&CHAIN_A, 5, 0, 1, &hash),
            proposal_signing_bytes(&CHAIN_B, 5, 0, 1, &hash)
        );
        let set = ValidatorSetKeys::dev_derived();
        assert!(verify_validator_signature(
            &set,
            1,
            &proposal_signing_bytes(&CHAIN_A, 5, 0, 1, &hash),
            &sig
        ));
        assert!(!verify_validator_signature(
            &set,
            1,
            &proposal_signing_bytes(&CHAIN_B, 5, 0, 1, &hash),
            &sig
        ));
    }
}
