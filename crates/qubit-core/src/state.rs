use std::collections::BTreeMap;

use qubit_crypto::hash256;

use crate::account::{Account, Address};
use crate::block::Block;
use crate::codec::Encode;
use crate::error::CoreError;
use crate::transaction::SignedTransaction;

/// Applies validated transactions to account state.
#[derive(Clone, Debug, Default)]
pub struct StateMachine {
    accounts: BTreeMap<Address, Account>,
}

impl StateMachine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn account(&self, id: &Address) -> Option<&Account> {
        self.accounts.get(id)
    }

    pub fn accounts(&self) -> &BTreeMap<Address, Account> {
        &self.accounts
    }

    pub fn insert_account(&mut self, addr: Address, account: Account) {
        self.accounts.insert(addr, account);
    }

    pub fn apply_block(&mut self, block: &Block) -> Result<(), CoreError> {
        for tx in &block.transactions {
            self.apply_transaction(tx)?;
        }
        Ok(())
    }

    /// Validate without mutating state.
    pub fn validate_transaction(&self, signed: &SignedTransaction) -> Result<(), CoreError> {
        if !signed.verify() {
            return Err(CoreError::InvalidSignature);
        }

        let sender = Address::from_public_key(&signed.tx.sender);
        let sender_acct = self
            .accounts
            .get(&sender)
            .ok_or(CoreError::InsufficientBalance {
                have: 0,
                need: signed.tx.value,
            })?;

        if sender_acct.nonce != signed.tx.nonce {
            return Err(CoreError::InvalidNonce {
                expected: sender_acct.nonce,
                got: signed.tx.nonce,
            });
        }

        if sender_acct.balance < signed.tx.value {
            return Err(CoreError::InsufficientBalance {
                have: sender_acct.balance,
                need: signed.tx.value,
            });
        }

        Ok(())
    }

    pub fn apply_transaction(&mut self, signed: &SignedTransaction) -> Result<(), CoreError> {
        self.validate_transaction(signed)?;

        let sender = Address::from_public_key(&signed.tx.sender);
        let recipient = signed.tx.recipient;
        let value = signed.tx.value;

        let sender_acct = self.accounts.get_mut(&sender).expect("validated");
        sender_acct.balance -= value;
        sender_acct.nonce += 1;

        self.accounts
            .entry(recipient)
            .or_insert_with(Account::default)
            .balance += value;

        Ok(())
    }

    pub fn state_root(&self) -> [u8; 32] {
        let mut entries: Vec<_> = self.accounts.iter().collect();
        entries.sort_by_key(|(id, _)| id.0);
        let mut buf = Vec::new();
        for (id, acct) in entries {
            id.0.encode(&mut buf);
            acct.balance.encode(&mut buf);
            acct.nonce.encode(&mut buf);
        }
        hash256(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::{dev_genesis, dev_keypair, DEV_GENESIS_BALANCE};
    use crate::transaction::Transaction;
    use qubit_crypto::DsaKeypair;

    fn signed_transfer(
        kp: &DsaKeypair,
        recipient: Address,
        value: u64,
        nonce: u64,
    ) -> SignedTransaction {
        let tx = Transaction {
            sender: kp.public.0,
            recipient,
            value,
            nonce,
        };
        let sig = kp.sign(&tx.signing_bytes());
        SignedTransaction {
            tx,
            signature: sig.0,
        }
    }

    #[test]
    fn transfer_updates_balances_and_nonce() {
        let (mut sm, _) = dev_genesis();
        let sender_kp = dev_keypair(0);
        let recipient_kp = dev_keypair(1);
        let sender = Address::from_public_key(&sender_kp.public.0);
        let recipient = Address::from_public_key(&recipient_kp.public.0);

        let tx = signed_transfer(&sender_kp, recipient, 500, 0);
        sm.apply_transaction(&tx).unwrap();

        assert_eq!(sm.account(&sender).unwrap().balance, DEV_GENESIS_BALANCE - 500);
        assert_eq!(sm.account(&sender).unwrap().nonce, 1);
        assert_eq!(
            sm.account(&recipient).unwrap().balance,
            DEV_GENESIS_BALANCE + 500
        );
    }

    #[test]
    fn rejects_insufficient_balance() {
        let (mut sm, _) = dev_genesis();
        let sender_kp = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx = signed_transfer(&sender_kp, recipient, DEV_GENESIS_BALANCE + 1, 0);
        assert!(matches!(
            sm.apply_transaction(&tx),
            Err(CoreError::InsufficientBalance { .. })
        ));
    }

    #[test]
    fn rejects_bad_nonce() {
        let (mut sm, _) = dev_genesis();
        let sender_kp = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx = signed_transfer(&sender_kp, recipient, 100, 1);
        assert!(matches!(
            sm.apply_transaction(&tx),
            Err(CoreError::InvalidNonce { .. })
        ));
    }

    #[test]
    fn rejects_bad_signature() {
        let (mut sm, _) = dev_genesis();
        let sender_kp = dev_keypair(0);
        let other_kp = dev_keypair(2);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let mut tx = signed_transfer(&sender_kp, recipient, 100, 0);
        tx.signature = signed_transfer(&other_kp, recipient, 100, 0).signature;
        assert!(matches!(
            sm.apply_transaction(&tx),
            Err(CoreError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_replay() {
        let (mut sm, _) = dev_genesis();
        let sender_kp = dev_keypair(0);
        let recipient = Address::from_public_key(&dev_keypair(1).public.0);
        let tx = signed_transfer(&sender_kp, recipient, 100, 0);
        sm.apply_transaction(&tx).unwrap();
        assert!(matches!(
            sm.apply_transaction(&tx),
            Err(CoreError::InvalidNonce { .. })
        ));
    }
}
