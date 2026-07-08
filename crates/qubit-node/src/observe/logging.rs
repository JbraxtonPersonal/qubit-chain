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
