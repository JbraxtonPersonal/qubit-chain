//! Phase 1 slashing: equivocation slashes the equivocating validator.
//!
//! This is an integration test (spawns a local 4-validator testnet).
//! Run explicitly:
//!
//!   cargo test -p qubit-node --release --test validator_slashing -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_consensus::{sign_vote, validator_keypair, ConsensusMessage, SignedVote, Vote, VoteType};
use qubit_node::rpc::{
    relay_consensus_to_peers, rpc_get_consensus_debug, rpc_get_status, rpc_get_validator_bond,
};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn port_base() -> u16 {
    25000 + ((std::process::id() % 700) as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, port_base() + 100 + id as u16)
}

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, port_base() + id as u16)
}

fn peers_except(id: u8) -> String {
    (0..4u8)
        .filter(|&p| p != id)
        .map(|p| gossip_addr(p).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Per-process durable-state dir, wiped at each test boundary so a node never
/// starts from chain data a previous test left behind.
fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-slashing-{}", std::process::id()))
}

fn spawn_node(id: u8) -> Child {
    let bin = env!("CARGO_BIN_EXE_qubit-node");
    Command::new(bin)
        .args([
            "--id",
            &id.to_string(),
            "--listen",
            &gossip_addr(id).to_string(),
            "--rpc",
            &rpc(id).to_string(),
            "--peers",
            &peers_except(id),
            "--data-dir",
            data_dir().to_str().unwrap(),
            "--dev-keys",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn validator {id}: {e}"))
}

fn cleanup_old_nodes() {
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "qubit-node.exe", "/T"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    thread::sleep(Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(data_dir());
}

fn stop_child(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_rpc_ready(addr: SocketAddr, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if rpc_get_status(addr).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("rpc {addr} not ready within {timeout:?}");
}

fn wait_until<F>(desc: &str, mut condition: F, timeout: Duration)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    let mut last_log = Instant::now();
    while start.elapsed() < timeout {
        if condition() {
            eprintln!("OK: {desc}");
            return;
        }
        if last_log.elapsed() >= Duration::from_secs(5) {
            eprintln!(
                "  still waiting: {desc} ({:.0}s)",
                start.elapsed().as_secs_f64()
            );
            last_log = Instant::now();
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("timed out waiting for: {desc} after {:?}", timeout);
}

fn snapshot_bond(label: &str, validator_id: u8, node_ids: &[u8]) {
    eprintln!("\n--- {label} (validator {validator_id}) ---");
    for nid in node_ids {
        let addr = rpc(*nid);
        let (bonded, active) = rpc_get_validator_bond(addr, validator_id).unwrap();
        eprintln!("  node v{nid}: bonded={bonded} active={active}");
    }
}

#[test]
#[ignore]
fn slashing_equivocation_is_detected_and_agreed() {
    cleanup_old_nodes();

    let mut nodes: Vec<Child> = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        wait_rpc_ready(rpc(id), Duration::from_secs(30));
    }

    // Wait until all nodes have produced at least one finalized height.
    wait_until(
        "consensus produces first finalized height",
        || {
            let h0 = rpc_get_status(rpc(0)).ok().map(|(h, _)| h).unwrap_or(0);
            let h1 = rpc_get_status(rpc(1)).ok().map(|(h, _)| h).unwrap_or(0);
            let h2 = rpc_get_status(rpc(2)).ok().map(|(h, _)| h).unwrap_or(0);
            let h3 = rpc_get_status(rpc(3)).ok().map(|(h, _)| h).unwrap_or(0);
            h0 > 0 && h1 == h0 && h2 == h0 && h3 == h0
        },
        Duration::from_secs(60),
    );

    let target = 2u8;
    let node_ids = [0u8, 1u8, 2u8, 3u8];

    snapshot_bond("before equivocation", target, &node_ids);

    // The votes only count as equivocation if they are for the height and round
    // the network is on when they arrive. The chain can move on between reading
    // that and the votes landing, so read it fresh and send again until the
    // slash is seen, instead of betting on one send.
    let all_rpcs: Vec<SocketAddr> = node_ids.iter().map(|&i| rpc(i)).collect();
    let send_equivocation = || {
        let (height, round) = loop {
            let d = rpc_get_consensus_debug(rpc(0)).unwrap();
            if d.live_height >= 1 {
                break (d.live_height, d.round);
            }
            thread::sleep(Duration::from_millis(500));
        };
        eprintln!("equivocation at height={height} round={round}");
        let sign = |block_hash: [u8; 32]| {
            let vote = Vote {
                vote_type: VoteType::Prevote,
                height,
                round,
                block_hash,
                validator: target,
            };
            let signature = sign_vote(
                &qubit_core::dev_chain_id(),
                &vote,
                &validator_keypair(target),
            );
            ConsensusMessage::Vote(SignedVote { vote, signature })
        };
        relay_consensus_to_peers(&all_rpcs, &sign([1u8; 32]));
        relay_consensus_to_peers(&all_rpcs, &sign([2u8; 32]));
    };

    let mut last_sent: Option<Instant> = None;

    wait_until(
        "equivocating validator bond slashed to 0 across all nodes",
        || {
            if last_sent.is_none_or(|t| t.elapsed() >= Duration::from_secs(3)) {
                send_equivocation();
                last_sent = Some(Instant::now());
            }
            node_ids.iter().all(|&nid| {
                let (bonded, active) = rpc_get_validator_bond(rpc(nid), target).unwrap();
                bonded == 0 && !active
            })
        },
        Duration::from_secs(90),
    );

    snapshot_bond("after equivocation", target, &node_ids);

    // Extra agreement check: state roots should match for all validators.
    let roots: Vec<[u8; 32]> = node_ids
        .iter()
        .map(|&nid| rpc_get_status(rpc(nid)).unwrap().1)
        .collect();
    assert!(roots.iter().all(|r| r == &roots[0]));

    for child in nodes {
        stop_child(child);
    }
    cleanup_old_nodes();
}
