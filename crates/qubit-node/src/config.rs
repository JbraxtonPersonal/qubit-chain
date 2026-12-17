//! Node CLI configuration: argument parsing, defaults, and help text.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use qubit_consensus::validator::ValidatorSet;
use qubit_network::{peers_for_testnet, PeerInfo, DEFAULT_MAX_CONNECTIONS};

use crate::keys::{default_key_file, default_validator_set_file, KeyMode};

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
    /// Seed peers to connect to first; the rest of the network is discovered
    /// from them via peer exchange. Carries `id` because the outbound handshake
    /// keys off the peer's id (see `qubit-network::session`).
    pub bootstrap: Vec<PeerInfo>,
    /// Upper bound on simultaneous peer connections.
    pub max_peers: usize,
    pub data_dir: PathBuf,
    /// Always-on metrics/health HTTP endpoint (`/metrics`, `/healthz`).
    pub metrics: SocketAddr,
    pub key_mode: KeyMode,
}

pub fn parse_node_config() -> Result<NodeConfig, String> {
    let mut validator_id = 0u8;
    let mut listen = "127.0.0.1:9000".to_string();
    let mut rpc: Option<SocketAddr> = None;
    let mut bootstrap_raw: Vec<String> = Vec::new();
    let mut legacy_peers: Vec<SocketAddr> = Vec::new();
    let mut max_peers = DEFAULT_MAX_CONNECTIONS;
    let mut data_dir: Option<PathBuf> = None;
    let mut metrics: Option<SocketAddr> = None;
    let mut dev_keys = false;
    let mut key_file: Option<PathBuf> = None;
    let mut validator_set: Option<PathBuf> = None;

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
            "--bootstrap-peers" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --bootstrap-peers value")?;
                for p in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    bootstrap_raw.push(p.to_string());
                }
            }
            // Deprecated: full positional peer list (validator ids implied by
            // order). Kept so existing harnesses/scripts keep working; prefer
            // --bootstrap-peers with explicit id@addr entries.
            "--peers" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --peers value")?;
                for p in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    legacy_peers.push(
                        SocketAddr::from_str(p).map_err(|e| format!("invalid peer {p}: {e}"))?,
                    );
                }
            }
            "--max-peers" => {
                i += 1;
                max_peers = args
                    .get(i)
                    .ok_or("missing --max-peers value")?
                    .parse()
                    .map_err(|_| "invalid --max-peers")?;
                if max_peers == 0 {
                    return Err("--max-peers must be >= 1".into());
                }
            }
            "--data-dir" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --data-dir value")?;
                data_dir = Some(PathBuf::from(raw));
            }
            "--metrics-addr" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --metrics-addr value")?;
                metrics = Some(
                    SocketAddr::from_str(raw)
                        .map_err(|e| format!("invalid --metrics-addr: {e}"))?,
                );
            }
            "--dev-keys" => {
                dev_keys = true;
            }
            "--key-file" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --key-file value")?;
                key_file = Some(PathBuf::from(raw));
            }
            "--validator-set" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --validator-set value")?;
                validator_set = Some(PathBuf::from(raw));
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
    let rpc =
        rpc.unwrap_or_else(|| SocketAddr::new(listen.ip(), listen.port().saturating_add(1000)));

    let bootstrap = resolve_bootstrap(validator_id, &bootstrap_raw, legacy_peers)?;

    // Default the metrics port off the RPC port so a fresh node is always
    // scrapable without extra flags, while staying clear of the gossip/RPC ports.
    let metrics =
        metrics.unwrap_or_else(|| SocketAddr::new(rpc.ip(), rpc.port().saturating_add(1000)));

    let key_mode = if dev_keys {
        if key_file.is_some() || validator_set.is_some() {
            return Err("--dev-keys cannot be combined with --key-file or --validator-set".into());
        }
        KeyMode::Dev
    } else {
        KeyMode::File {
            key_file: key_file.unwrap_or_else(default_key_file),
            validator_set: validator_set.unwrap_or_else(default_validator_set_file),
        }
    };

    Ok(NodeConfig {
        validator_id,
        listen,
        rpc,
        bootstrap,
        max_peers,
        data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
        metrics,
        key_mode,
    })
}

/// Build the gossip bootstrap set, preferring explicit `--bootstrap-peers` and
/// falling back to the deprecated positional `--peers` list.
fn resolve_bootstrap(
    validator_id: u8,
    bootstrap_raw: &[String],
    legacy_peers: Vec<SocketAddr>,
) -> Result<Vec<PeerInfo>, String> {
    if !bootstrap_raw.is_empty() {
        if !legacy_peers.is_empty() {
            tracing::warn!("--peers ignored because --bootstrap-peers was provided");
        }
        return bootstrap_raw.iter().map(|s| PeerInfo::parse(s)).collect();
    }
    if !legacy_peers.is_empty() {
        tracing::warn!("--peers is deprecated; use --bootstrap-peers id@addr,...");
    }
    Ok(peers_for_testnet(validator_id, legacy_peers))
}

pub fn print_node_help() {
    eprintln!(
        "qubit-node — post-quantum Layer-1 node\n\n\
         Usage:\n  \
         qubit-node --id <0-3> --listen <addr> [--rpc <addr>] \
         --bootstrap-peers <id@addr,...>\n  \
         qubit-node wallet <subcommand> [options]\n\n\
         Node options:\n  \
         --id              Validator index (0-3)\n  \
         --listen          TCP gossip listen address (default 127.0.0.1:9000)\n  \
         --rpc             TCP RPC listen address (default listen port + 1000)\n  \
         --bootstrap-peers Comma-separated seed peers as id@addr (e.g. 1@127.0.0.1:9001)\n  \
         --peers           DEPRECATED: positional gossip addresses (ids implied by order)\n  \
         --max-peers       Max simultaneous peer connections (default 32)\n  \
         --data-dir        Durable state directory (default ./qubit-data)\n  \
         --metrics-addr    Metrics/health HTTP endpoint (default rpc port + 1000)\n  \
         --key-file        Validator private key file (default $QUBIT_KEY_FILE or /etc/qubit/validator.key)\n  \
         --validator-set   Validator public-key registry (default $QUBIT_VALIDATOR_SET or /etc/qubit/validator-set)\n  \
         --dev-keys        DEV/CI ONLY: deterministic keys from validator id\n\n\
         Key subcommands:\n  \
         key export-pubkey --key-file <path> [--id <0-3>]\n  \
         key generate --key-file <path>\n\n\
         Wallet subcommands:\n  \
         wallet address --seed <N>\n  \
         wallet balance --seed <N> --rpc <ADDR>\n  \
         wallet send --seed <N> --to <HEX> --value <V> --rpc <ADDR>\n  \
         --help            Show this help"
    );
}
