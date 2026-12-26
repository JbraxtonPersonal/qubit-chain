//! Simple TCP RPC for balance queries, transaction submission, peer relay, and
//! finalized-block catch-up, split by concern:
//!
//! - [`protocol`] — request/response message types and their codec.
//! - [`wire`]     — TCP framing and the low-level call/connect helpers.
//! - [`server`]   — the listening RPC server and per-request handling.
//! - [`client`]   — typed client calls plus peer relay/push helpers.
//! - [`sync`]     — peer-driven finalized-block catch-up.
//!
//! Public items are re-exported here so callers keep using `crate::rpc::X`.

mod client;
mod protocol;
mod server;
mod sync;
mod wire;

pub use client::{
    max_peer_finalized_height, relay_consensus_to_peers, relay_tx_to_peers, rpc_get_account,
    rpc_get_balance, rpc_get_block, rpc_get_chain_info, rpc_get_consensus_debug,
    rpc_get_halt_status, rpc_get_history, rpc_get_node_health, rpc_get_stake, rpc_get_status,
    rpc_get_validator_bond, rpc_submit_tx, ChainInfo, ConsensusDebugView, HaltStatusView,
    StakeInfo, StakeStatus,
};
pub use server::{spawn_rpc_server, OutboundMsg, TxBroadcast};
pub use sync::{agreed_checkpoint, ask_history, sync_from_peers, SyncPeers};
pub use wire::wait_as_a_command;
