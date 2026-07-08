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

use qubit_core::VALIDATOR_COUNT;
use qubit_network::{GossipIdentity, GossipNode};
use qubit_node::observe::{self, registry::HealthRegistry};
use qubit_node::rpc;
use qubit_node::runtime::NodeRuntime;

use bootstrap::bootstrap_engine;
use config::{parse_node_config, print_node_help};
use keys::NodeKeys;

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

    let node_keys = match NodeKeys::resolve(&config.key_mode, config.validator_id) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "failed to load validator keys");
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

    // The RPC catch-up/liveness plane targets the explicitly-configured peers.
    // Gossip discovery (below) is a separate plane and does not mutate this set.
    let peer_rpc_offset = config.rpc.port().saturating_sub(config.listen.port());
    let peer_rpcs: Vec<SocketAddr> = config
        .bootstrap
        .iter()
        .map(|p| SocketAddr::new(p.addr.ip(), p.addr.port().saturating_add(peer_rpc_offset)))
        .collect();

    let gossip = match GossipNode::bind(
        GossipIdentity::new(
            config.validator_id,
            node_keys.material.dsa.clone(),
            node_keys.material.kem.clone(),
        ),
        config.listen,
        config.bootstrap.clone(),
        config.max_peers,
        Arc::new(node_keys.validator_set.clone()),
    ) {
        Ok(g) => g,
        Err(e) => {
            tracing::error!(error = ?e, "failed to bind network");
            std::process::exit(1);
        }
    };
    let (outbound_tx, outbound_rx) = mpsc::channel();

    let (engine, store) = match bootstrap_engine(config.validator_id, &config.data_dir, &node_keys) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize durable storage");
            std::process::exit(1);
        }
    };

    // Seed observability with the bonds already in effect so the slash watcher's
    // baseline is genesis/resumed state, not a spurious set of "slashes".
    let mut initial_bonds = [0u64; VALIDATOR_COUNT];
    for (id, bond) in initial_bonds.iter_mut().enumerate() {
        *bond = engine.state().validator_bonded_stake(id as u8).unwrap_or(0);
    }
    let registry = Arc::new(HealthRegistry::new(initial_bonds));

    let consensus = Arc::new(Mutex::new(engine));

    rpc::spawn_rpc_server(
        config.rpc,
        Arc::clone(&consensus),
        peer_rpcs.clone(),
        Arc::clone(&registry),
        outbound_tx,
    );
    observe::http::spawn(config.metrics, Arc::clone(&consensus), Arc::clone(&registry));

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
    if args.len() >= 2 && args[1] == "wallet" {
        if let Err(e) = wallet::run_wallet() {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    run_node();
}
