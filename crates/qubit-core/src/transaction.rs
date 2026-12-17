use crate::account::Address;
use crate::account::Amount;
use crate::codec::{Decode, Encode};
use crate::CoreError;

/// Unsigned transfer transaction body.
/// Separates transaction signatures from every other signed message type.
const TX_SIGNING_DOMAIN: &[u8] = b"qubit-tx/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub sender: [u8; qubit_crypto::DSA_PUBKEY_LEN],
    pub recipient: Address,
    pub value: Amount,
    pub nonce: u64,
}

impl Transaction {
    /// Bytes a sender signs. The domain tag and chain id are part of them so a
    /// signature made for one network is worthless on another, and cannot be
    /// confused with a signature over any other kind of message.
    pub fn signing_bytes(&self, chain_id: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(TX_SIGNING_DOMAIN);
        out.extend_from_slice(chain_id);
        self.sender.encode(&mut out);
        self.recipient.0.encode(&mut out);
        self.value.encode(&mut out);
        self.nonce.encode(&mut out);
        out
    }
}

impl Encode for Transaction {
    fn encode(&self, out: &mut Vec<u8>) {
        self.sender.encode(out);
        self.recipient.0.encode(out);
        self.value.encode(out);
        self.nonce.encode(out);
    }
}

impl Decode for Transaction {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (sender, mut off) = <[u8; qubit_crypto::DSA_PUBKEY_LEN]>::decode(buf)?;
        let (recipient, n) = <[u8; 32]>::decode(&buf[off..])?;
        off += n;
        let (value, n) = Amount::decode(&buf[off..])?;
        off += n;
        let (nonce, n) = u64::decode(&buf[off..])?;
        off += n;
        Ok((
            Transaction {
                sender,
                recipient: Address(recipient),
                value,
                nonce,
            },
            off,
        ))
    }
}

/// Transaction with ML-DSA signature attached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    pub tx: Transaction,
    pub signature: [u8; qubit_crypto::DSA_SIG_LEN],
}

impl SignedTransaction {
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        qubit_crypto::hash256(&buf)
    }

    pub fn verify(&self, chain_id: &[u8; 32]) -> bool {
        let pk = qubit_crypto::DsaPublicKey::from_bytes(self.tx.sender);
        let sig = qubit_crypto::DsaSignature(self.signature);
        pk.verify(&self.tx.signing_bytes(chain_id), &sig)
    }
}

impl Encode for SignedTransaction {
    fn encode(&self, out: &mut Vec<u8>) {
        self.tx.encode(out);
        self.signature.encode(out);
    }
}

impl Decode for SignedTransaction {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (tx, mut off) = Transaction::decode(buf)?;
        let (signature, n) = <[u8; qubit_crypto::DSA_SIG_LEN]>::decode(&buf[off..])?;
        off += n;
        Ok((SignedTransaction { tx, signature }, off))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_crypto::DsaKeypair;

    #[test]
    fn signed_tx_roundtrip_and_verify() {
        let kp = DsaKeypair::generate();
        let tx = Transaction {
            sender: kp.public.0,
            recipient: Address([1u8; 32]),
            value: 100,
            nonce: 0,
        };
        let chain_id = [9u8; 32];
        let sig = kp.sign(&tx.signing_bytes(&chain_id));
        let signed = SignedTransaction {
            tx,
            signature: sig.0,
        };
        assert!(signed.verify(&chain_id));
        assert!(
            !signed.verify(&[8u8; 32]),
            "a signature for one chain must not verify on another"
        );

        let mut bytes = Vec::new();
        signed.encode(&mut bytes);
        let (decoded, _) = SignedTransaction::decode(&bytes).unwrap();
        assert_eq!(decoded, signed);
    }
}
