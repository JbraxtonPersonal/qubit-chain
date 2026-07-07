//! qubit-chain node — wires crypto, core state, BFT consensus, and TCP gossip.
//!
//! This is a thin entry point; the work lives in focused modules:
//! - [`config`]    — CLI parsing, defaults, help text.
//! - [`wallet`]    — wallet subcommands (address / balance / send).
//! - [`bootstrap`] — durable load-or-genesis engine construction.

mod bootstrap;
mod config;
mod wallet;

use std::env;
use std::net::SocketAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use qubit_network::{GossipIdentity, GossipNode};
use qubit_node::rpc;
use qubit_node::runtime::NodeRuntime;

use bootstrap::bootstrap_engine;
use config::{parse_node_config, print_node_help};

fn run_node() {
    let config = match parse_node_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            print_node_help();
            std::process::exit(1);
        }
    };

    eprintln!(
        "qubit-node starting validator={} listen={} rpc={} bootstrap={} max_peers={}",
        config.validator_id,
        config.listen,
        config.rpc,
        config.bootstrap.len(),
        config.max_peers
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
        GossipIdentity::from_validator(config.validator_id),
        config.listen,
        config.bootstrap.clone(),
        config.max_peers,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("failed to bind network: {e:?}");
            std::process::exit(1);
        }
    };
    let (outbound_tx, outbound_rx) = mpsc::channel();

    let (engine, store) = match bootstrap_engine(config.validator_id, &config.data_dir) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("failed to initialize durable storage: {e}");
            std::process::exit(1);
        }
    };
    let consensus = Arc::new(Mutex::new(engine));

    rpc::spawn_rpc_server(config.rpc, Arc::clone(&consensus), peer_rpcs.clone(), outbound_tx);

    if !gossip.wait_for_peers(1, Duration::from_secs(8)) {
        eprintln!(
            "warning: no gossip peers connected yet (have {})",
            gossip.connected_peer_count()
        );
    }
    thread::sleep(Duration::from_millis(500));

    let runtime = NodeRuntime::new(gossip, consensus, peer_rpcs, store, outbound_rx);
    runtime.run();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "wallet" {
        if let Err(e) = wallet::run_wallet() {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    run_node();
}
