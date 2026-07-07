//! Node CLI configuration: argument parsing, defaults, and help text.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use qubit_consensus::validator::ValidatorSet;

/// Default parent directory for per-validator durable state.
///
/// A concrete default (rather than requiring `--data-dir`) is deliberate: a
/// missing flag must NOT silently disable persistence, or a node would "just
/// work" in dev and quietly lose all state on restart in production. Each
/// validator gets its own file under this directory so multiple local nodes do
/// not collide.
pub const DEFAULT_DATA_DIR: &str = "qubit-data";

pub struct NodeConfig {
    pub validator_id: u8,
    pub listen: SocketAddr,
    pub rpc: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub data_dir: PathBuf,
}

pub fn parse_node_config() -> Result<NodeConfig, String> {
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
                rpc = Some(SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"))?);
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
    let rpc = rpc.unwrap_or_else(|| SocketAddr::new(listen.ip(), listen.port().saturating_add(1000)));

    Ok(NodeConfig {
        validator_id,
        listen,
        rpc,
        peers,
        data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
    })
}

pub fn print_node_help() {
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
