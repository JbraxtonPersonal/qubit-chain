//! qubit-chain node — wires crypto, core state, BFT consensus, and TCP gossip.
//!
//! This is a thin entry point; the work lives in focused modules:
//! - [`config`]    — CLI parsing, defaults, help text.
//! - [`wallet`]    — wallet subcommands (address / balance / send).
//! - [`bootstrap`] — durable load-or-genesis engine construction.

mod bootstrap;
mod config;
mod keys;
mod wallet;

use std::env;
use std::net::SocketAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use qubit_network::{GossipIdentity, GossipNode, NodeId, NodeIdentity};
use qubit_node::observe::{self, registry::HealthRegistry};
use qubit_node::rpc;
use qubit_node::runtime::NodeRuntime;

/// Messages from RPC threads waiting for the runtime loop.
const OUTBOUND_QUEUE_CAPACITY: usize = 4096;

use bootstrap::{bootstrap_engine, Bootstrapped};
use config::{parse_node_config, print_node_help, resolve_seeds};

fn run_node() {
    // Structured logging must be installed before anything logs (including
    // config parsing warnings).
    observe::logging::init();

    let config = match parse_node_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            print_node_help();
            std::process::exit(1);
        }
    };

    tracing::info!(
        validator = config.validator_id,
        listen = %config.listen,
        rpc = %config.rpc,
        metrics = %config.metrics,
        bootstrap = config.bootstrap.len(),
        max_peers = config.max_peers,
        "qubit-node starting"
    );

    // Durable load-or-genesis first: this resolves keys, reconciles the
    // validator set (persisted vs. local file), and yields the material the
    // gossip identity below is built from.
    let Bootstrapped {
        engine,
        store,
        material,
        validator_set,
    } = match bootstrap_engine(
        config.validator_id,
        &config.data_dir,
        &config.key_mode,
        &config.network,
        config.join,
    ) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize node (keys/storage)");
            std::process::exit(1);
        }
    };

    // The RPC catch-up/liveness plane targets the explicitly-configured peers.
    // Gossip discovery (below) is a separate plane and does not mutate this set.
    let peer_rpc_offset = config.rpc.port().saturating_sub(config.listen.port());
    let peer_rpcs: Vec<SocketAddr> = config
        .bootstrap
        .iter()
        .map(|p| {
            SocketAddr::new(
                p.addr().ip(),
                p.addr().port().saturating_add(peer_rpc_offset),
            )
        })
        .collect();

    let seeds = match resolve_seeds(&config.bootstrap, &validator_set) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "invalid --bootstrap-peers");
            std::process::exit(1);
        }
    };
    // Who may steer consensus at startup. The runtime keeps this current as
    // the registry changes.
    let validator_nodes: Vec<NodeId> = engine
        .consensus_participants()
        .iter()
        .map(|key| NodeId::from_public_key(&qubit_crypto::DsaPublicKey(*key)))
        .collect();

    let gossip = match GossipNode::bind_with_consensus_senders(
        // The node key is the validator's consensus key, so peers can verify a
        // validator's network identity against the validator set alone.
        GossipIdentity::new(NodeIdentity::from_seed(material.dsa.seed())),
        config.listen,
        seeds,
        config.max_peers,
        // Anyone may connect and relay, but only validators steer consensus.
        Some(validator_nodes),
    ) {
        Ok(g) => g,
        Err(e) => {
            tracing::error!(error = ?e, "failed to bind network");
            std::process::exit(1);
        }
    };
    // Bounded: if the runtime falls behind, RPC threads wait here instead of
    // queueing messages without limit. RPC threads are themselves capped.
    let (outbound_tx, outbound_rx) = mpsc::sync_channel(OUTBOUND_QUEUE_CAPACITY);

    // Seed observability with the bonds already in effect so the slash watcher's
    // baseline is genesis/resumed state, not a spurious set of "slashes".
    let initial_bonds: Vec<_> = engine
        .state()
        .validator_ids()
        .map(|id| engine.state().validator_bonded_stake(id).unwrap_or(0))
        .collect();
    let registry = Arc::new(HealthRegistry::new(initial_bonds));

    let consensus = Arc::new(Mutex::new(engine));

    rpc::spawn_rpc_server(
        config.rpc,
        Arc::clone(&consensus),
        Arc::clone(&store),
        peer_rpcs.clone(),
        Arc::clone(&registry),
        outbound_tx,
    );
    observe::http::spawn(
        config.metrics,
        Arc::clone(&consensus),
        Arc::clone(&registry),
    );

    if !gossip.wait_for_peers(1, Duration::from_secs(8)) {
        tracing::warn!(
            connected = gossip.connected_peer_count(),
            "no gossip peers connected yet"
        );
    }
    thread::sleep(Duration::from_millis(500));

    let runtime = NodeRuntime::new(gossip, consensus, peer_rpcs, store, registry, outbound_rx);
    runtime.run();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "key" {
        if let Err(e) = keys::run_key_subcommand() {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() >= 2 && args[1] == "genesis" {
        if let Err(e) = keys::run_genesis_subcommand() {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() >= 2 && args[1] == "wallet" {
        if let Err(e) = wallet::run_wallet() {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    // Run the node on a worker thread with a generous stack. Startup moves large
    // fixed-size ML-DSA/ML-KEM key material and state arrays by value; Windows'
    // 1 MiB default main-thread stack is too small for those debug-build frames
    // (Linux's 8 MiB main stack is fine, but this keeps behavior consistent).
    let handle = thread::Builder::new()
        .name("qubit-node".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(run_node)
        .expect("spawn node worker thread");
    if handle.join().is_err() {
        std::process::exit(1);
    }
}
