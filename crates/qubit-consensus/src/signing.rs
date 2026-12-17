use qubit_core::codec::Encode;
use qubit_core::view::SigningKeys;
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
    set: &impl SigningKeys,
    vote: &Vote,
    signature: &[u8; DSA_SIG_LEN],
) -> bool {
    verify_with(
        set,
        vote.validator,
        &vote_signing_bytes(chain_id, vote),
        signature,
    )
}

/// Check `signature` over `message` against the key `set` assigns to `id`. A
/// number the set does not know has no key and never verifies.
fn verify_with(
    set: &impl SigningKeys,
    id: ValidatorId,
    message: &[u8],
    signature: &[u8; DSA_SIG_LEN],
) -> bool {
    set.signing_key(id)
        .is_some_and(|key| key.verify(message, &qubit_crypto::DsaSignature(*signature)))
}

pub fn verify_proposal(
    chain_id: &[u8; 32],
    set: &impl SigningKeys,
    signed: &SignedProposal,
) -> bool {
    // The signer is whoever proposes this round. The block's own `proposer`
    // field names whoever first built it, which differs when a validator
    // re-proposes the block it is locked on, so it only has to be a real
    // validator, not the signer.
    signed.block.header.height == signed.height
        && set.signing_key(signed.block.header.proposer).is_some()
        && verify_with(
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
    use qubit_core::validator_keys::{validator_keypair, verify_validator_signature};
    use qubit_core::ValidatorSetKeys;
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

    fn proposal_by(signer: u8, header_proposer: u8) -> SignedProposal {
        let (_, mut block) = qubit_core::dev_genesis();
        block.header.proposer = header_proposer;
        let signature = sign_proposal(
            &CHAIN_A,
            block.header.height,
            3,
            signer,
            &block.proposal_hash(),
            &validator_keypair(signer),
        );
        SignedProposal {
            height: block.header.height,
            round: 3,
            proposer: signer,
            block,
            signature,
        }
    }

    #[test]
    fn a_locked_block_can_be_reproposed_by_a_validator_other_than_its_builder() {
        let set = ValidatorSetKeys::dev_derived();
        // Validator 2 signs the proposal; validator 0 built the block originally.
        assert!(verify_proposal(&CHAIN_A, &set, &proposal_by(2, 0)));
        assert!(verify_proposal(&CHAIN_A, &set, &proposal_by(2, 2)));
    }

    #[test]
    fn a_block_naming_a_builder_outside_the_set_is_rejected() {
        let set = ValidatorSetKeys::dev_derived();
        assert!(!verify_proposal(&CHAIN_A, &set, &proposal_by(2, 200)));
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
