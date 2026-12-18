//! Structured logging setup.
//!
//! One process-wide `tracing` subscriber, configured from the environment so
//! operators can raise/lower verbosity without a rebuild:
//!   `QBT_LOG=debug` (preferred) or the standard `RUST_LOG=...`.
//! Default level is `info`, which is where all always-on node events live
//! (finalization, slashing, halt, peer churn, sync). Library crates
//! (`qubit-consensus`, `qubit-network`) emit via `tracing` macros and inherit
//! this subscriber.

use tracing_subscriber::filter::EnvFilter;

use super::NodeHealth;

/// Install the global subscriber. Idempotent: safe to call more than once (e.g.
/// tests) — a second call is a no-op rather than a panic.
pub fn init() {
    let filter = EnvFilter::try_from_env("QBT_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("info"));

    // `try_init` returns Err if a subscriber is already set; that is fine.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_level(true)
        .try_init();
}

/// Emit the periodic health heartbeat. Single definition shared by the runtime
/// tick and tests so the log line cannot drift from [`NodeHealth`].
pub fn log_health_snapshot(h: &NodeHealth) {
    tracing::info!(
        status = h.status_label(),
        // The seat only means something while the node holds one.
        seat = h.is_member.then_some(h.validator_id),
        member = h.is_member,
        finalized_height = h.finalized_height,
        live_height = h.live_height,
        round = h.round,
        step = h.step,
        has_proposal = h.has_proposal,
        prevotes = h.prevote_count,
        precommits = h.precommit_count,
        block_prevotes = h.block_prevotes,
        nil_prevotes = h.nil_prevotes,
        block_precommits = h.block_precommits,
        nil_precommits = h.nil_precommits,
        halted = h.halted,
        stalled = h.stalled,
        active_validators = h.active_validators,
        min_active_floor = h.min_active_floor,
        quorum = h.quorum,
        absent_validators = h.absent_validators,
        connected_peers = h.connected_peers,
        known_peers = h.known_peers,
        blocks_behind = h.blocks_behind,
        syncing = h.syncing,
        slash_events = h.slash_count,
        state_root = %hex4(&h.state_root),
        "node health"
    );
}

fn hex4(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}
