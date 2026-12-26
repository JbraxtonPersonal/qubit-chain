//! Node CLI configuration: argument parsing, defaults, and help text.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use qubit_core::{Checkpoint, ValidatorSetKeys, VALIDATOR_COUNT};
use qubit_storage::{HistoryPolicy, STATE_COPY_EVERY};
/// Seconds between blocks on a real network. Every time-based number in the
/// staking and issuance rules is sized for this.
const DEFAULT_MIN_BLOCK_SECONDS: u64 = 6;

use qubit_network::{NodeId, PeerId, PeerInfo, DEFAULT_MAX_CONNECTIONS};

use crate::keys::{default_key_file, default_validator_set_file, KeyMode};

/// Default parent directory for per-validator durable state.
///
/// A concrete default (rather than requiring `--data-dir`) is deliberate: a
/// missing flag must NOT silently disable persistence, or a node would "just
/// work" in dev and quietly lose all state on restart in production. Each
/// validator gets its own file under this directory so multiple local nodes do
/// not collide.
pub const DEFAULT_DATA_DIR: &str = "qubit-data";

/// A seed peer as written on the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapSeed {
    /// `<64-hex node id>@addr`: any node, validator or not.
    Node(PeerInfo),
    /// `<validator index>@addr`: shorthand for a validator in the loaded
    /// validator set. The index is looked up there, never in built-in dev keys.
    Validator { index: u8, addr: SocketAddr },
}

impl BootstrapSeed {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (id, addr) = s
            .split_once('@')
            .ok_or_else(|| format!("bootstrap peer must be id@addr, got `{s}`"))?;
        let id = id.trim();
        // A validator index is a short run of digits; a node id is 64 hex digits,
        // so the two forms cannot be confused.
        if !id.is_empty() && id.len() <= 3 && id.bytes().all(|b| b.is_ascii_digit()) {
            let index: u8 = id
                .parse()
                .map_err(|_| format!("invalid validator index in `{s}`"))?;
            let addr = SocketAddr::from_str(addr.trim())
                .map_err(|e| format!("invalid peer address in `{s}`: {e}"))?;
            return Ok(BootstrapSeed::Validator { index, addr });
        }
        PeerInfo::parse(s).map(BootstrapSeed::Node)
    }

    pub fn addr(&self) -> SocketAddr {
        match self {
            BootstrapSeed::Node(p) => p.addr,
            BootstrapSeed::Validator { addr, .. } => *addr,
        }
    }
}

pub struct NodeConfig {
    pub validator_id: u8,
    pub listen: SocketAddr,
    pub rpc: SocketAddr,
    /// Seed peers to connect to first; the rest of the network is discovered
    /// from them via peer exchange. Resolved to node ids once the validator set
    /// is loaded (see `crate::network_ids`).
    pub bootstrap: Vec<BootstrapSeed>,
    /// Upper bound on simultaneous peer connections.
    pub max_peers: usize,
    /// Seconds between blocks. Zero proposes as fast as votes arrive.
    pub min_block_seconds: u64,
    pub data_dir: PathBuf,
    pub history: HistoryPolicy,
    /// Where to start if peers no longer have the block this node needs.
    pub checkpoint: Option<Checkpoint>,
    /// Always-on metrics/health HTTP endpoint (`/metrics`, `/healthz`).
    pub metrics: SocketAddr,
    /// Read-only JSON API for explorers and tools.
    pub api: SocketAddr,
    pub key_mode: KeyMode,
    pub network: NetworkOptions,
    /// This node is not a genesis validator. It follows the chain and takes a
    /// seat only if the registry gives it one.
    pub join: bool,
}

/// Rules a dev network is created with. They only matter when the chain is
/// first created: a node that resumes reads them back from its own saved
/// state, so a changed flag can never move a running chain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkOptions {
    /// First height on the open validator set (protocol version 2).
    pub staking_from: Option<u64>,
    /// Blocks per epoch, for a network that wants shorter ones than mainline.
    pub epoch_blocks: Option<u64>,
}

pub fn parse_node_config() -> Result<NodeConfig, String> {
    let mut validator_id = 0u8;
    let mut listen = "127.0.0.1:9000".to_string();
    let mut rpc: Option<SocketAddr> = None;
    let mut bootstrap_raw: Vec<String> = Vec::new();
    let mut legacy_peers: Vec<SocketAddr> = Vec::new();
    let mut max_peers = DEFAULT_MAX_CONNECTIONS;
    let mut min_block_seconds: Option<u64> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut history = HistoryPolicy::default();
    let mut checkpoint: Option<Checkpoint> = None;
    let mut metrics: Option<SocketAddr> = None;
    let mut api: Option<SocketAddr> = None;
    let mut dev_keys = false;
    let mut dev_validators = qubit_core::VALIDATOR_COUNT;
    let mut key_file: Option<PathBuf> = None;
    let mut validator_set: Option<PathBuf> = None;
    let mut genesis: Option<PathBuf> = None;
    let mut network = NetworkOptions::default();
    let mut join = false;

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
            "--keep-blocks" => {
                i += 1;
                history.keep_blocks = match args.get(i).ok_or("missing --keep-blocks value")? {
                    all if all == "all" => None,
                    n => Some(n.parse().map_err(|_| "invalid --keep-blocks")?),
                };
            }
            "--state-every" => {
                i += 1;
                history.state_every = args
                    .get(i)
                    .ok_or("missing --state-every value")?
                    .parse()
                    .map_err(|_| "invalid --state-every")?;
            }
            "--checkpoint" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --checkpoint value")?;
                checkpoint = Some(raw.parse().map_err(|e| format!("--checkpoint: {e}"))?);
            }
            "--api-addr" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --api-addr value")?;
                api = Some(
                    raw.parse()
                        .map_err(|e| format!("invalid --api-addr: {e}"))?,
                );
            }
            "--metrics-addr" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --metrics-addr value")?;
                metrics = Some(
                    SocketAddr::from_str(raw)
                        .map_err(|e| format!("invalid --metrics-addr: {e}"))?,
                );
            }
            "--min-block-seconds" => {
                i += 1;
                min_block_seconds = Some(
                    args.get(i)
                        .ok_or("missing --min-block-seconds value")?
                        .parse()
                        .map_err(|_| "invalid --min-block-seconds")?,
                );
            }
            "--dev-keys" => {
                dev_keys = true;
            }
            "--dev-validators" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --dev-validators value")?;
                dev_validators = raw
                    .parse()
                    .map_err(|e| format!("invalid --dev-validators: {e}"))?;
                // Dev keys are derived from a small seed space.
                if !(4..=16).contains(&dev_validators) {
                    return Err("--dev-validators must be between 4 and 16".into());
                }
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
            "--genesis" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --genesis value")?;
                genesis = Some(PathBuf::from(raw));
            }
            "--join" => {
                join = true;
            }
            "--staking-from" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --staking-from value")?;
                let height: u64 = raw
                    .parse()
                    .map_err(|e| format!("invalid --staking-from: {e}"))?;
                if height == 0 {
                    return Err("--staking-from must be at least 1".into());
                }
                network.staking_from = Some(height);
            }
            "--epoch-blocks" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --epoch-blocks value")?;
                let blocks: u64 = raw
                    .parse()
                    .map_err(|e| format!("invalid --epoch-blocks: {e}"))?;
                if blocks == 0 {
                    return Err("--epoch-blocks must be at least 1".into());
                }
                network.epoch_blocks = Some(blocks);
            }
            "--help" | "-h" => {
                print_node_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let listen = SocketAddr::from_str(&listen).map_err(|e| format!("invalid listen: {e}"))?;
    let rpc =
        rpc.unwrap_or_else(|| SocketAddr::new(listen.ip(), listen.port().saturating_add(1000)));

    let bootstrap = resolve_bootstrap(validator_id, &bootstrap_raw, legacy_peers)?;

    // This machine only: a tool runs beside the node or behind its operator's
    // web server, and neither needs another port open to the world.
    let api =
        api.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], rpc.port().saturating_add(2000))));
    // Default the metrics port off the RPC port so a fresh node is always
    // scrapable without extra flags, while staying clear of the gossip/RPC ports.
    let metrics =
        metrics.unwrap_or_else(|| SocketAddr::new(rpc.ip(), rpc.port().saturating_add(1000)));

    // A real network's rules come from its genesis ceremony, not from flags a
    // node operator could mistype.
    if (network.staking_from.is_some() || network.epoch_blocks.is_some()) && !dev_keys {
        return Err("--staking-from and --epoch-blocks need --dev-keys".into());
    }

    // Nodes compare state copies taken at the same heights, so on a real network
    // the spacing is not up to the operator.
    if history.state_every != STATE_COPY_EVERY && !dev_keys {
        return Err("--state-every needs --dev-keys".into());
    }
    let least = HistoryPolicy::min_keep_blocks(history.state_every);
    if history.keep_blocks.is_some_and(|keep| keep < least) {
        return Err(format!("--keep-blocks must be at least {least}, or `all`"));
    }

    let key_mode = if dev_keys {
        if key_file.is_some() || validator_set.is_some() || genesis.is_some() {
            return Err(
                "--dev-keys cannot be combined with --key-file, --validator-set or --genesis"
                    .into(),
            );
        }
        KeyMode::Dev {
            validators: dev_validators,
        }
    } else {
        KeyMode::File {
            key_file: key_file.unwrap_or_else(default_key_file),
            validator_set: validator_set.unwrap_or_else(default_validator_set_file),
            genesis,
        }
    };

    Ok(NodeConfig {
        validator_id,
        listen,
        rpc,
        bootstrap,
        max_peers,
        // A real network paces its blocks; the dev and CI networks run flat out
        // so tests finish, unless a test asks for a pace.
        min_block_seconds: min_block_seconds.unwrap_or(if dev_keys {
            0
        } else {
            DEFAULT_MIN_BLOCK_SECONDS
        }),
        data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
        history,
        checkpoint,
        metrics,
        api,
        key_mode,
        network,
        join,
    })
}

/// Build the gossip bootstrap set, preferring explicit `--bootstrap-peers` and
/// falling back to the deprecated positional `--peers` list.
fn resolve_bootstrap(
    validator_id: u8,
    bootstrap_raw: &[String],
    legacy_peers: Vec<SocketAddr>,
) -> Result<Vec<BootstrapSeed>, String> {
    if !bootstrap_raw.is_empty() {
        if !legacy_peers.is_empty() {
            tracing::warn!("--peers ignored because --bootstrap-peers was provided");
        }
        return bootstrap_raw
            .iter()
            .map(|s| BootstrapSeed::parse(s))
            .collect();
    }
    if legacy_peers.is_empty() {
        // Isolated startup with zero peers is legitimate: a node recovering from
        // its own durable state must boot and serve it before any peer is up.
        return Ok(Vec::new());
    }
    tracing::warn!("--peers is deprecated; use --bootstrap-peers id@addr,...");
    // The legacy list is every other validator, in ascending index order. It
    // predates variable-size sets and only ever described the four-node dev
    // network, so it stays at that size; use --bootstrap-peers for anything else.
    let others: Vec<u8> = (0..VALIDATOR_COUNT as u8)
        .filter(|&id| id != validator_id)
        .collect();
    if others.len() != legacy_peers.len() {
        return Err(format!(
            "--peers needs {} addresses (every other validator), got {}",
            others.len(),
            legacy_peers.len()
        ));
    }
    Ok(others
        .into_iter()
        .zip(legacy_peers)
        .map(|(index, addr)| BootstrapSeed::Validator { index, addr })
        .collect())
}

pub fn print_node_help() {
    eprintln!(
        "qubit-node — post-quantum Layer-1 node\n\n\
         Usage:\n  \
         qubit-node --id <N> --listen <addr> [--rpc <addr>] \
         --bootstrap-peers <id@addr,...>\n  \
         qubit-node wallet <subcommand> [options]\n\n\
         Node options:\n  \
         --id              Validator index in the validator set\n  \
         --listen          TCP gossip listen address (default 127.0.0.1:9000)\n  \
         --rpc             TCP RPC listen address (default listen port + 1000)\n  \
         --bootstrap-peers Comma-separated seed peers as id@addr, where id is a validator index (1@127.0.0.1:9001) or a 64-hex node id\n  \
         --peers           DEPRECATED: positional gossip addresses (ids implied by order)\n  \
         --max-peers       Max simultaneous peer connections (default 32)\n  \
         --data-dir        Durable state directory (default ./qubit-data)\n  \
         --keep-blocks     Recent blocks to keep, at least 20000, or `all` (default 50000)\n  \
         --checkpoint      Block to start from, as height:hash, if peers no longer have older ones (default: agreed by the listed peers)\n  \
         --api-addr        Read-only JSON API, see docs/API.md (default 127.0.0.1, rpc port + 2000)\n  \
         --metrics-addr    Metrics/health HTTP endpoint (default rpc port + 1000)\n  \
         --key-file        Validator private key file (default $QUBIT_KEY_FILE or /etc/qubit/validator.key)\n  \
         --validator-set   Validator public-key registry (default $QUBIT_VALIDATOR_SET or /etc/qubit/validator-set)\n  \
         --genesis         The network's launch file: validators, owners and name. Replaces --validator-set\n  \
         --min-block-seconds  Seconds between blocks (default 6 on a real network, 0 with --dev-keys)\n  \
         --dev-keys        DEV/CI ONLY: deterministic keys from validator id\n  \
         --join            Not a genesis validator: follow the chain, and vote once the registry seats this key\n  \
         --staking-from    DEV/CI ONLY: height where the open validator set starts (new chains only)\n  \
         --epoch-blocks    DEV/CI ONLY: blocks per epoch (new chains only)\n  \
         --state-every     DEV/CI ONLY: blocks between state copies\n  \
         --dev-validators  DEV/CI ONLY: size of the dev validator set with --dev-keys (4-16, default 4)\n\n\
         Key subcommands:\n  \
         key export-pubkey --key-file <path> [--id <N>]\n  \
         key generate --key-file <path>\n  \
         genesis check <genesis-file>   Build the launch and print its chain id, block hash and state root\n  \
         checkpoint <rpc addr,...>      Print the newest checkpoint all of those nodes agree on\n\n\
         Wallet subcommands:\n  \
         wallet address --seed <N>\n  \
         wallet balance --seed <N> --rpc <ADDR>\n  \
         wallet send --seed <N> --to <HEX> --value <V> --rpc <ADDR>\n  \
         wallet bond|unbond --amount <BASE UNITS> <signer> --rpc <ADDR>   (version 2 only)\n  \
         wallet unjail|stake <signer> --rpc <ADDR>\n  \
         signer: --seed <N> | --dev-validator <N> | --key-file <PATH> (bond needs the last two)\n  \
         --help            Show this help"
    );
}

/// Node id of every validator, indexed by validator id. A validator's node key is
/// its consensus key, so this is derived from the validator set rather than
/// configured separately.
pub fn validator_node_ids(set: &ValidatorSetKeys) -> Vec<NodeId> {
    (0..set.len())
        .map(|i| NodeId::from_public_key(set.dsa(i as u8)))
        .collect()
}

/// Turn command-line seeds into dialable peers, resolving validator-index
/// shorthand against the loaded validator set.
pub fn resolve_seeds(
    seeds: &[BootstrapSeed],
    set: &ValidatorSetKeys,
) -> Result<Vec<PeerInfo>, String> {
    let ids = validator_node_ids(set);
    seeds
        .iter()
        .map(|seed| match seed {
            BootstrapSeed::Node(p) => Ok(*p),
            BootstrapSeed::Validator { index, addr } => {
                let node = ids.get(*index as usize).ok_or_else(|| {
                    format!("validator index {index} is out of range (0..{})", ids.len())
                })?;
                Ok(PeerInfo {
                    addr: *addr,
                    id: PeerId::from_node(*node),
                })
            }
        })
        .collect()
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    #[test]
    fn node_ids_and_seed_shorthand_follow_the_size_of_the_validator_set() {
        let set = ValidatorSetKeys::dev_derived_n(7);
        let ids = validator_node_ids(&set);
        assert_eq!(ids.len(), 7);
        let seeds = [BootstrapSeed::parse("6@127.0.0.1:9006").unwrap()];
        let peers = resolve_seeds(&seeds, &set).unwrap();
        assert_eq!(peers[0].id, PeerId::from_node(ids[6]));
        let past_the_end = [BootstrapSeed::parse("7@127.0.0.1:9007").unwrap()];
        assert!(resolve_seeds(&past_the_end, &set).is_err());
    }

    #[test]
    fn parses_validator_index_and_node_id_forms() {
        let v = BootstrapSeed::parse("2@127.0.0.1:9002").unwrap();
        assert_eq!(
            v,
            BootstrapSeed::Validator {
                index: 2,
                addr: "127.0.0.1:9002".parse().unwrap()
            }
        );
        let hex = "ab".repeat(32);
        let n = BootstrapSeed::parse(&format!("{hex}@10.0.0.1:9000")).unwrap();
        assert!(matches!(n, BootstrapSeed::Node(_)));
    }

    #[test]
    fn rejects_malformed_seeds() {
        assert!(BootstrapSeed::parse("127.0.0.1:9000").is_err());
        assert!(BootstrapSeed::parse("999@127.0.0.1:9000").is_err());
        assert!(BootstrapSeed::parse("1@not-an-addr").is_err());
        assert!(BootstrapSeed::parse("zz@127.0.0.1:9000").is_err());
    }

    #[test]
    fn legacy_peers_map_to_the_other_validators_in_order() {
        let addrs: Vec<SocketAddr> = (1..4u16)
            .map(|i| format!("127.0.0.1:{}", 9000 + i).parse().unwrap())
            .collect();
        let seeds = resolve_bootstrap(0, &[], addrs).unwrap();
        let idx: Vec<u8> = seeds
            .iter()
            .map(|s| match s {
                BootstrapSeed::Validator { index, .. } => *index,
                _ => panic!("expected validator seed"),
            })
            .collect();
        assert_eq!(idx, vec![1, 2, 3]);
    }

    #[test]
    fn legacy_peers_with_wrong_count_are_rejected() {
        let one: Vec<SocketAddr> = vec!["127.0.0.1:9001".parse().unwrap()];
        assert!(resolve_bootstrap(0, &[], one).is_err());
    }
}
