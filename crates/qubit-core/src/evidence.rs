//! Slashing evidence carried in blocks and applied deterministically at block processing time.

use qubit_crypto::{hash256, DsaPublicKey};

use crate::codec::{Decode, Encode};
use crate::consensus_signing::verify_signed_vote;
use crate::consensus_vote::{SignedVote, VoteType};
use crate::error::CoreError;
use crate::registry::ValidatorKey;
use crate::validator::ValidatorId;
use crate::SigningKeys;

/// Phase-1 cap on evidence items per block to bound block growth from spam.
///
/// Reasoning: with 4 validators, one equivocation per validator per height/round
/// is the practical upper bound for meaningful evidence in a single block.
pub const MAX_EVIDENCE_PER_BLOCK: usize = 4;

/// Two conflicting signed votes from the same validator at the same height/round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationEvidence {
    /// The public key that signed both votes. A vote only names a seat number,
    /// and seat numbers stop meaning anything once the set changes, so the key
    /// travels with the evidence: that is what lets a validator be punished
    /// after it has left the active set, for as long as its stake is locked.
    pub signer: ValidatorKey,
    pub vote_a: SignedVote,
    pub vote_b: SignedVote,
}

/// A "set" of one: every seat number maps to the evidence's own signer key.
/// Used so the same checks run whether the signer is found by seat (before
/// staking) or by key (under staking).
struct SignerOnly(DsaPublicKey);

impl SigningKeys for SignerOnly {
    fn signing_key(&self, _id: ValidatorId) -> Option<&DsaPublicKey> {
        Some(&self.0)
    }
}

impl EquivocationEvidence {
    /// Stable identity for replay protection.
    pub fn evidence_hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        hash256(&buf)
    }

    /// Verification before staking: the key that signed has to be the one the
    /// fixed validator set assigns to the voted seat.
    pub fn verify(&self, chain_id: &[u8; 32], set: &impl SigningKeys) -> Result<(), CoreError> {
        match set.signing_key(self.vote_a.vote.validator) {
            Some(key) if key.0 == self.signer => {}
            Some(_) => {
                return Err(CoreError::InvalidEvidence(
                    "evidence signer is not the key of that validator".into(),
                ))
            }
            None => {
                return Err(CoreError::InvalidValidator {
                    id: self.vote_a.vote.validator,
                })
            }
        }
        self.verify_conflict(chain_id, set)
    }

    /// Verification under staking: only the signatures and the conflict are
    /// checked. Whether the key has stake to punish is the registry's question.
    /// A key that signs conflicting votes has incriminated itself whatever seat
    /// it claimed, so no history of old validator sets is needed.
    pub fn verify_signer(&self, chain_id: &[u8; 32]) -> Result<(), CoreError> {
        self.verify_conflict(chain_id, &SignerOnly(DsaPublicKey(self.signer)))
    }

    /// Both signatures valid and the votes truly conflict.
    fn verify_conflict(
        &self,
        chain_id: &[u8; 32],
        set: &impl SigningKeys,
    ) -> Result<(), CoreError> {
        if !verify_signed_vote(chain_id, set, &self.vote_a.vote, &self.vote_a.signature) {
            return Err(CoreError::InvalidEvidence(
                "equivocation vote_a signature invalid".into(),
            ));
        }
        if !verify_signed_vote(chain_id, set, &self.vote_b.vote, &self.vote_b.signature) {
            return Err(CoreError::InvalidEvidence(
                "equivocation vote_b signature invalid".into(),
            ));
        }

        let a = &self.vote_a.vote;
        let b = &self.vote_b.vote;
        if a.validator != b.validator {
            return Err(CoreError::InvalidEvidence(
                "equivocation votes must be from same validator".into(),
            ));
        }
        if set.signing_key(a.validator).is_none() {
            return Err(CoreError::InvalidValidator { id: a.validator });
        }
        if a.vote_type != b.vote_type {
            return Err(CoreError::InvalidEvidence(
                "equivocation votes must be same vote type".into(),
            ));
        }
        if a.height != b.height || a.round != b.round {
            return Err(CoreError::InvalidEvidence(
                "equivocation votes must share height and round".into(),
            ));
        }
        if a.block_hash == b.block_hash {
            return Err(CoreError::InvalidEvidence(
                "equivocation votes must have different block hashes".into(),
            ));
        }

        Ok(())
    }

    pub fn validator(&self) -> ValidatorId {
        self.vote_a.vote.validator
    }

    pub fn vote_type(&self) -> VoteType {
        self.vote_a.vote.vote_type
    }
}

impl Encode for EquivocationEvidence {
    fn encode(&self, out: &mut Vec<u8>) {
        self.signer.encode(out);
        self.vote_a.encode(out);
        self.vote_b.encode(out);
    }
}

impl Decode for EquivocationEvidence {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (signer, mut off) = <ValidatorKey>::decode(buf)?;
        let (vote_a, n) = SignedVote::decode(&buf[off..])?;
        off += n;
        let (vote_b, n) = SignedVote::decode(&buf[off..])?;
        off += n;
        Ok((
            EquivocationEvidence {
                signer,
                vote_a,
                vote_b,
            },
            off,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_signing::vote_signing_bytes;
    use crate::consensus_vote::Vote;
    use crate::validator_keys::validator_keypair;
    use crate::validator_set::ValidatorSetKeys;

    fn signed(vote: Vote) -> SignedVote {
        let sig = validator_keypair(vote.validator)
            .sign(&vote_signing_bytes(&crate::genesis::dev_chain_id(), &vote))
            .0;
        SignedVote {
            vote,
            signature: sig,
        }
    }

    #[test]
    fn equivocation_evidence_roundtrip_and_verify() {
        let vote_a = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: [1u8; 32],
            validator: 2,
        };
        let vote_b = Vote {
            block_hash: [2u8; 32],
            ..vote_a
        };
        let ev = EquivocationEvidence {
            signer: crate::validator_keys::validator_public_key(2).0,
            vote_a: signed(vote_a),
            vote_b: signed(vote_b),
        };
        let mut buf = Vec::new();
        ev.encode(&mut buf);
        let (decoded, _) = EquivocationEvidence::decode(&buf).unwrap();
        assert_eq!(decoded, ev);
        assert!(ev
            .verify(
                &crate::genesis::dev_chain_id(),
                &ValidatorSetKeys::dev_derived()
            )
            .is_ok());
    }

    #[test]
    fn evidence_from_another_chain_does_not_verify() {
        let vote_a = Vote {
            vote_type: VoteType::Prevote,
            height: 1,
            round: 0,
            block_hash: [1u8; 32],
            validator: 2,
        };
        let vote_b = Vote {
            block_hash: [2u8; 32],
            ..vote_a
        };
        let ev = EquivocationEvidence {
            signer: crate::validator_keys::validator_public_key(2).0,
            vote_a: signed(vote_a),
            vote_b: signed(vote_b),
        };
        // Same key on a different network: those two votes are not a crime here.
        assert!(ev
            .verify(&[0x42; 32], &ValidatorSetKeys::dev_derived())
            .is_err());
    }
}
