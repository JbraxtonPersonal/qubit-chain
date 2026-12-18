//! Random transaction streams against the state machine, checked against what
//! must hold whatever the stream is.
//!
//! The streams mix good and bad transactions: wrong nonces, fee caps under the
//! base fee, amounts beyond the balance, bonds and unbonds, unfunded senders,
//! sending to oneself. A failing seed replays exactly; it is in the message.

use super::*;
use crate::genesis::{dev_genesis, dev_keypair};
use crate::transaction::Transaction;
use crate::validator_set::ValidatorSetKeys;
use qubit_crypto::{DsaKeypair, KEM_PUBKEY_LEN};

const V2: u32 = STAKING_VERSION;
const BASE: Amount = 100;
const STEPS: usize = 300;

/// Small reproducible generator; the standard library has none.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn start() -> StateMachine {
    let (sm, _) = dev_genesis();
    let mut sm = sm.with_staking_params(StakingParams {
        fee: crate::fees::FeeParams {
            min_base_fee: BASE,
            ..crate::fees::FeeParams::MAINLINE
        },
        ..StakingParams::MAINLINE
    });
    sm.base_fee = BASE;
    sm
}

fn nonce_of(sm: &StateMachine, who: &Address) -> u64 {
    sm.account(who).map_or(0, |a| a.nonce)
}

fn balance_of(sm: &StateMachine, who: &Address) -> Amount {
    sm.account(who).map_or(0, |a| a.balance)
}

/// One random transaction, good or bad, from one of a few senders.
fn random_tx(rng: &mut Rng, sm: &StateMachine, senders: &[DsaKeypair]) -> SignedTransaction {
    let kp = &senders[rng.below(senders.len() as u64) as usize];
    let who = Address::from_public_key(&kp.public.0);
    let balance = balance_of(sm, &who);
    let nonce = match rng.below(10) {
        0 => nonce_of(sm, &who) + 1 + rng.below(3),
        1 => nonce_of(sm, &who).saturating_sub(1),
        _ => nonce_of(sm, &who),
    };
    let amount = match rng.below(6) {
        0 => 0,
        1 => balance.saturating_add(1 + rng.below(10) as Amount),
        2 => balance / 2,
        _ => rng.below(5_000) as Amount,
    };
    let to = match rng.below(4) {
        0 => who,
        n => Address([n as u8; 32]),
    };
    let mut tx = Transaction::transfer(kp.public.0, to, amount, nonce);
    tx.fee_cap = match rng.below(5) {
        0 => BASE - 1,
        1 => 0,
        _ => BASE + rng.below(200) as Amount,
    };
    tx.tip = rng.below(80) as Amount;
    tx.body = match rng.below(8) {
        0 => TxBody::Bond {
            kem_key: [rng.below(255) as u8; KEM_PUBKEY_LEN],
            amount,
        },
        1 => TxBody::BeginUnbond { amount },
        2 => TxBody::Unjail,
        _ => tx.body,
    };
    let sig = kp.sign(&tx.signing_bytes(&crate::genesis::dev_chain_id()));
    SignedTransaction {
        tx,
        signature: sig.0,
    }
}

/// Run one stream and return the final state root. Panics, naming the seed,
/// when an invariant breaks.
fn run(seed: u64) -> [u8; 32] {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut sm = start();
    let senders: Vec<DsaKeypair> = (0..5).map(dev_keypair).collect();
    let proposer = Address([0xEE; 32]);
    let mut accepted = 0u32;

    for step in 0..STEPS {
        let height = 1 + step as u64 / 3;
        let ctx = TxContext {
            height,
            protocol_version: V2,
            proposer: Some(proposer),
        };
        let signed = random_tx(&mut rng, &sm, &senders);
        let who = Address::from_public_key(&signed.tx.sender);
        let (root, supply, nonce) = (
            sm.state_root(),
            sm.total_supply().expect("supply fits"),
            nonce_of(&sm, &who),
        );

        match sm.apply_transaction(&signed, ctx) {
            Ok(()) => {
                accepted += 1;
                assert_eq!(
                    sm.total_supply().unwrap(),
                    supply - BASE,
                    "seed {seed} step {step}: an accepted transaction must burn exactly the base fee and nothing else"
                );
                assert_eq!(
                    nonce_of(&sm, &who),
                    nonce + 1,
                    "seed {seed} step {step}: nonce moves by one"
                );
            }
            Err(_) => {
                assert_eq!(
                    sm.state_root(),
                    root,
                    "seed {seed} step {step}: a refused transaction must change nothing"
                );
            }
        }

        // What is saved and loaded is the same state.
        if step % 50 == 49 {
            let again =
                StateMachine::from_snapshot(ValidatorSetKeys::dev_derived(), sm.export_snapshot())
                    .expect("snapshot loads");
            assert_eq!(
                again.state_root(),
                sm.state_root(),
                "seed {seed} step {step}: snapshot round trip"
            );
        }
    }
    assert!(accepted > 20, "seed {seed}: the stream barely did anything");
    sm.state_root()
}

#[test]
fn random_streams_keep_the_books_balanced_and_refusals_harmless() {
    for seed in 1..=8 {
        run(seed);
    }
}

#[test]
fn the_same_stream_always_ends_in_the_same_state() {
    // Two separate runs share nothing but the seed, so any dependence on
    // hash-map order or other hidden state would show as different roots.
    for seed in [3, 11] {
        assert_eq!(run(seed), run(seed), "seed {seed}");
    }
}
