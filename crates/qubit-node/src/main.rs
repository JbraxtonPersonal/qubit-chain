//! qubit-chain node — wires crypto, core state, BFT consensus, and TCP gossip.

use qubit_node::runtime::NodeRuntime;
use qubit_node::rpc;

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use qubit_consensus::engine::ConsensusEngine;
use qubit_consensus::validator::ValidatorSet;
use qubit_core::account::Address;
use qubit_core::dev_genesis;
use qubit_core::dev_keypair;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_network::{peers_for_testnet, GossipIdentity, GossipNode};
use qubit_storage::ChainStore;

/// Default parent directory for per-validator durable state.
///
/// A concrete default (rather than requiring `--data-dir`) is deliberate: a
/// missing flag must NOT silently disable persistence, or a node would "just
/// work" in dev and quietly lose all state on restart in production. Each
/// validator gets its own file under this directory so multiple local nodes do
/// not collide.
const DEFAULT_DATA_DIR: &str = "qubit-data";

struct NodeConfig {
    validator_id: u8,
    listen: SocketAddr,
    rpc: SocketAddr,
    peers: Vec<SocketAddr>,
    data_dir: PathBuf,
}

fn parse_node_config() -> Result<NodeConfig, String> {
    let mut validator_id = 0u8;
    let mut listen = "127.0.0.1:9000".to_string();
    let mut rpc: Option<SocketAddr> = None;
    let mut peers = Vec::new();
    let mut data_dir: Option<PathBuf> = None;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--id" => {
                i += 1;
                validator_id = args
                    .get(i)
                    .ok_or("missing --id value")?
                    .parse()
                    .map_err(|_| "invalid --id")?;
            }
            "--listen" => {
                i += 1;
                listen = args.get(i).ok_or("missing --listen value")?.clone();
            }
            "--rpc" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --rpc value")?;
                rpc = Some(
                    SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"))?,
                );
            }
            "--peers" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --peers value")?;
                for p in raw.split(',') {
                    if !p.is_empty() {
                        peers.push(
                            SocketAddr::from_str(p.trim())
                                .map_err(|e| format!("invalid peer {p}: {e}"))?,
                        );
                    }
                }
            }
            "--data-dir" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --data-dir value")?;
                data_dir = Some(PathBuf::from(raw));
            }
            "--help" | "-h" => {
                print_node_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if !ValidatorSet::is_valid(validator_id) {
        return Err(format!("validator id must be 0..3, got {validator_id}"));
    }

    let listen = SocketAddr::from_str(&listen).map_err(|e| format!("invalid listen: {e}"))?;
    let rpc = rpc.unwrap_or_else(|| {
        SocketAddr::new(
            listen.ip(),
            listen.port().saturating_add(1000),
        )
    });

    Ok(NodeConfig {
        validator_id,
        listen,
        rpc,
        peers,
        data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
    })
}

fn print_node_help() {
    eprintln!(
        "qubit-node — post-quantum Layer-1 node (Milestone 1)\n\n\
         Usage:\n  \
         qubit-node --id <0-3> --listen <addr> [--rpc <addr>] --peers <addr,addr,...>\n  \
         qubit-node wallet <subcommand> [options]\n\n\
         Node options:\n  \
         --id       Validator index (0-3)\n  \
         --listen   TCP gossip listen address (default 127.0.0.1:9000)\n  \
         --rpc      TCP RPC listen address (default listen port + 1000)\n  \
         --peers    Comma-separated peer gossip addresses\n  \
         --data-dir Durable state directory (default ./qubit-data)\n\n\
         Wallet subcommands:\n  \
         wallet address --seed <N>\n  \
         wallet balance --seed <N> --rpc <ADDR>\n  \
         wallet send --seed <N> --to <HEX> --value <V> --rpc <ADDR>\n  \
         --help     Show this help"
    );
}

fn run_wallet() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        return Err("usage: qubit-node wallet <address|balance|send> ...".into());
    }

    match args[2].as_str() {
        "address" => wallet_address(&args[3..]),
        "balance" => wallet_balance(&args[3..]),
        "send" => wallet_send(&args[3..]),
        other => Err(format!("unknown wallet subcommand: {other}")),
    }
}

fn parse_seed_flag(args: &[String]) -> Result<u8, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--seed" {
            let raw = args.get(i + 1).ok_or("missing --seed value")?;
            return raw.parse().map_err(|_| "invalid --seed".into());
        }
        i += 1;
    }
    Err("missing --seed".into())
}

fn parse_rpc_flag(args: &[String]) -> Result<SocketAddr, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--rpc" {
            let raw = args.get(i + 1).ok_or("missing --rpc value")?;
            return SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"));
        }
        i += 1;
    }
    Err("missing --rpc".into())
}

fn wallet_address(args: &[String]) -> Result<(), String> {
    let seed = parse_seed_flag(args)?;
    let kp = dev_keypair(seed);
    let addr = Address::from_public_key(&kp.public.0);
    println!("{}", addr.to_hex());
    Ok(())
}

fn wallet_balance(args: &[String]) -> Result<(), String> {
    let seed = parse_seed_flag(args)?;
    let rpc = parse_rpc_flag(args)?;
    let kp = dev_keypair(seed);
    let addr = Address::from_public_key(&kp.public.0);
    let balance = rpc::rpc_get_balance(rpc, addr)?;
    println!("{balance}");
    Ok(())
}

fn wallet_send(args: &[String]) -> Result<(), String> {
    let mut seed = None;
    let mut to_hex = None;
    let mut value = None;
    let mut rpc_addr = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                i += 1;
                seed = Some(
                    args.get(i)
                        .ok_or("missing --seed value")?
                        .parse()
                        .map_err(|_| "invalid --seed")?,
                );
            }
            "--to" => {
                i += 1;
                to_hex = Some(args.get(i).ok_or("missing --to value")?.clone());
            }
            "--value" => {
                i += 1;
                value = Some(
                    args.get(i)
                        .ok_or("missing --value value")?
                        .parse()
                        .map_err(|_| "invalid --value")?,
                );
            }
            "--rpc" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --rpc value")?;
                rpc_addr = Some(
                    SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"))?,
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let seed = seed.ok_or("missing --seed")?;
    let to_hex = to_hex.ok_or("missing --to")?;
    let value = value.ok_or("missing --value")?;
    let rpc_addr = rpc_addr.ok_or("missing --rpc")?;

    let kp = dev_keypair(seed);
    let sender_addr = Address::from_public_key(&kp.public.0);
    let recipient = Address::from_hex(&to_hex).map_err(|_| "invalid --to hex address")?;

    let (_, nonce) = rpc::rpc_get_account(rpc_addr, sender_addr)?;

    let tx_body = Transaction {
        sender: kp.public.0,
        recipient,
        value,
        nonce,
    };
    let sig = kp.sign(&tx_body.signing_bytes());
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };

    rpc::rpc_submit_tx(rpc_addr, &signed)?;
    println!("submitted tx hash={}", hex_encode(&signed.hash()));
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Build the consensus engine, resuming from durable state when available.
///
/// - If the store holds a snapshot, rebuild the engine from disk at the exact
///   persisted height (no genesis reset, no history replay). This is what lets a
///   node — including a full-cluster restart with no peers yet reachable —
///   resume from its own local data.
/// - Otherwise (first run) apply dev genesis and immediately persist it so the
///   store is never empty after startup.
fn bootstrap_engine(validator_id: u8, data_dir: &std::path::Path) -> Result<ConsensusEngine, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;
    let db_path = data_dir.join(format!("validator-{validator_id}.redb"));
    let store = ChainStore::open(&db_path).map_err(|e| format!("open store: {e}"))?;

    match store.load_snapshot().map_err(|e| format!("load snapshot: {e}"))? {
        Some(snapshot) => {
            let height = snapshot.finalized_height;
            let chain = store
                .load_chain(height)
                .map_err(|e| format!("load chain 0..={height}: {e}"))?;
            eprintln!(
                "resuming validator {validator_id} from durable state at finalized height {height} ({})",
                db_path.display()
            );
            let mut engine = ConsensusEngine::from_snapshot(validator_id, snapshot, chain);
            engine.attach_store(store);
            Ok(engine)
        }
        None => {
            eprintln!(
                "no durable state found; initializing validator {validator_id} from genesis ({})",
                db_path.display()
            );
            let (state, genesis_block) = dev_genesis();
            let mut engine = ConsensusEngine::with_genesis(validator_id, state, &genesis_block);
            engine.attach_store(store);
            // Record genesis so the store is never empty after first startup.
            engine.persist_head();
            Ok(engine)
        }
    }
}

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
        "qubit-node starting validator={} listen={} rpc={} peers={}",
        config.validator_id,
        config.listen,
        config.rpc,
        config.peers.len()
    );

    let peer_rpc_offset = config.rpc.port().saturating_sub(config.listen.port());
    let peer_rpcs: Vec<SocketAddr> = config
        .peers
        .iter()
        .map(|p| SocketAddr::new(p.ip(), p.port().saturating_add(peer_rpc_offset)))
        .collect();

    let gossip = match GossipNode::bind(
        GossipIdentity::from_validator(config.validator_id),
        config.listen,
        peers_for_testnet(config.validator_id, config.peers),
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("failed to bind network: {e:?}");
            std::process::exit(1);
        }
    };
    let (outbound_tx, outbound_rx) = mpsc::channel();

    let engine = match bootstrap_engine(config.validator_id, &config.data_dir) {
        Ok(engine) => engine,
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

    let runtime = NodeRuntime::new(gossip, consensus, peer_rpcs, outbound_rx);
    runtime.run();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "wallet" {
        if let Err(e) = run_wallet() {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    run_node();
}
