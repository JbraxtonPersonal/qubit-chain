//! Verification that observability gaps 1–2 (and related 3–4) are closed:
//! - Health log line includes quorum / min_active_floor / absent_validators.
//! - Sync-path commit_participants forgery logs the specific CoreError, not a
//!   generic peer-switch message.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use qubit_consensus::engine::ConsensusEngine;
use qubit_consensus::message::{SignedVote, Vote, VoteType};
use qubit_consensus::signing;
use qubit_consensus::validator::ValidatorSet;
use qubit_core::block::{Block, BlockHeader};
use qubit_core::validator_keys as keys;
use qubit_core::{dev_genesis, StateMachine, DEV_TESTNET_BOND_AMOUNT, VALIDATOR_COUNT};
use qubit_node::observe::logging::log_health_snapshot;
use qubit_node::observe::registry::HealthRegistry;
use qubit_node::observe::snapshot;

struct LogBuffer(Arc<Mutex<String>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push_str(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn capture_logs<F: FnOnce()>(f: F) -> String {
    let buf = Arc::new(Mutex::new(String::new()));
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_level(true)
        .with_writer(move || LogBuffer(writer.clone()))
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let guard = buf.lock().unwrap_or_else(|p| p.into_inner());
    guard.clone()
}

fn honest_height1_block(state: &StateMachine, genesis: &Block) -> Block {
    let mut block = Block {
        header: BlockHeader {
            protocol_version: 1,
            height: 1,
            prev_hash: genesis.hash(),
            state_root: [0u8; 32],
            proposer: ValidatorSet::dev_proposer(1, 0),
            timestamp: 1,
        },
        transactions: Vec::new(),
        evidence: Vec::new(),
        last_commit_precommits: Vec::new(),
        commit_participants: Default::default(),
        commit_precommits: Vec::new(),
    };
    block.header.state_root = state.preview_state_root_after_proposal(&block).unwrap();
    let proposal_hash = block.proposal_hash();
    let mut mask = qubit_core::ValidatorBitmap::empty(4);
    let mut cert = Vec::new();
    for vid in 0u8..VALIDATOR_COUNT as u8 {
        let precommit = Vote {
            vote_type: VoteType::Precommit,
            height: 1,
            round: 0,
            block_hash: proposal_hash,
            validator: vid,
        };
        let signature = signing::sign_vote(
            &qubit_core::dev_chain_id(),
            &precommit,
            &keys::validator_keypair(vid),
        );
        cert.push(SignedVote {
            vote: precommit,
            signature,
        });
        mask.set(vid as usize);
    }
    block.commit_participants = mask;
    block.commit_precommits = cert;
    block
}

/// Simulate participation shrinking while consensus stays live (the proxy for
/// quorum-floor degradation). Health logs must now carry quorum/floor/absent so
/// an operator can reconstruct the trajectory from logs alone.
#[test]
fn health_log_carries_quorum_floor_and_absent_through_degradation() {
    let (state, genesis) = dev_genesis();
    let engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);
    let consensus = Arc::new(Mutex::new(engine));
    let registry = Arc::new(HealthRegistry::new(vec![
        DEV_TESTNET_BOND_AMOUNT;
        VALIDATOR_COUNT
    ]));

    let logs = capture_logs(|| {
        // Step 0: full validator set participating.
        let h = snapshot(&consensus, &registry);
        log_health_snapshot(&h);
        eprintln!("\n--- STEP 0 (4 active) ---\n{h:?}");

        // Step 1: one validator marked unreachable — quorum still 3 of 3 active.
        consensus.lock().unwrap().mark_validator_absent(3);
        let h = snapshot(&consensus, &registry);
        log_health_snapshot(&h);
        eprintln!("\n--- STEP 1 (3 active, 1 absent) ---\n{h:?}");

        // Step 2: second absent — active drops below floor=3, halt fires.
        consensus.lock().unwrap().mark_validator_absent(2);
        let h = snapshot(&consensus, &registry);
        log_health_snapshot(&h);
        eprintln!("\n--- STEP 2 (2 active, halt) ---\n{h:?}");
    });

    eprintln!("\n=== CAPTURED HEALTH LOGS ===\n{logs}");

    assert!(
        logs.contains("node health") && logs.contains("active_validators=4"),
        "step 0 must log full active set"
    );
    assert!(
        logs.contains("quorum=3") && logs.contains("min_active_floor=3"),
        "step 0 must log quorum and floor"
    );
    assert!(
        logs.contains("absent_validators=0"),
        "step 0 must log absent count"
    );

    assert!(
        logs.contains("active_validators=3") && logs.contains("absent_validators=1"),
        "step 1 must show one absent validator"
    );
    assert!(
        logs.contains("validator marked absent"),
        "absent transitions must be logged"
    );

    assert!(
        logs.contains("active_validators=2")
            && logs.contains("absent_validators=2")
            && logs.contains("halted=true"),
        "step 2 must show halt with two absent"
    );
    assert!(
        logs.contains("consensus HALT"),
        "halt transition must be logged"
    );
    // When halted, debug_view reports quorum=0 (not participating); the log must
    // still carry it so operators see the floor was breached, not silent shrink.
    assert!(
        logs.contains("quorum=0"),
        "halted step must log quorum field"
    );
}

/// Sync via catch_up_block: valid linkage + state root, forged commit_participants.
#[test]
fn sync_commit_participants_forgery_logs_specific_reason() {
    let (state, genesis) = dev_genesis();
    let mut block = honest_height1_block(&state, &genesis);
    // Forge participation bitmask: mark validator 0 absent while its precommit
    // remains in the certificate (the original commit_participants vulnerability).
    block.commit_participants.clear(0);

    let mut node = ConsensusEngine::with_dev_genesis(3, state, &genesis);
    let logs = capture_logs(|| {
        let _ = node.catch_up_block(block);
    });

    eprintln!("\n=== SYNC FORGERY LOGS ===\n{logs}");

    assert!(
        logs.contains("sync: rejected caught-up block failing verification"),
        "sync rejection must be logged"
    );
    assert!(
        logs.contains("commit_participants does not match signed certificate"),
        "must name the commit_participants forgery reason"
    );
    assert!(
        !logs.contains("unverifiable/forking block"),
        "must not use the old generic sync peer-switch message"
    );
    assert_eq!(
        node.finalized_height(),
        0,
        "forged block must not be adopted"
    );
}
