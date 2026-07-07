//! End-to-end test: 4-validator testnet survives one validator failure and catch-up.
//!
//! Run explicitly (not part of default `cargo test --workspace`):
//!   cargo test -p qubit-node --release --test validator_failure -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::genesis::DEV_GENESIS_BALANCE;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_node::rpc::{rpc_get_account, rpc_get_balance, rpc_get_status, rpc_submit_tx};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn port_base() -> u16 {
    // Avoid collisions with leftover processes from prior runs.
    24000 + ((std::process::id() % 800) as u16)
}

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, port_base() + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, port_base() + 100 + id as u16)
}

fn peers_except(id: u8) -> String {
    (0..4u8)
        .filter(|&p| p != id)
        .map(|p| gossip_addr(p).to_string())
        .collect::<Vec<_>>()
        .join(",")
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
        if last_log.elapsed() >= Duration::from_secs(10) {
            eprintln!("  still waiting: {desc} ({:.0}s)", start.elapsed().as_secs_f64());
            last_log = Instant::now();
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("timed out waiting for: {desc} after {:?}", timeout);
}

fn submit_transfer(from_seed: u8, to_seed: u8, value: u64, via_rpc: SocketAddr) {
    let sender = dev_keypair(from_seed);
    let sender_addr = Address::from_public_key(&sender.public.0);
    let recipient = Address::from_public_key(&dev_keypair(to_seed).public.0);
    let (_, nonce) = rpc_get_account(via_rpc, sender_addr).expect("account query");
    let tx_body = Transaction {
        sender: sender.public.0,
        recipient,
        value,
        nonce,
    };
    let sig = sender.sign(&tx_body.signing_bytes());
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };
    rpc_submit_tx(via_rpc, &signed).expect("submit tx");
}

fn stop_child(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
#[ignore = "slow multi-process e2e; run with: cargo test -p qubit-node --release --test validator_failure -- --ignored --nocapture"]
fn validator_failure_bft_liveness_and_catchup() {
    cleanup_old_nodes();
    eprintln!(
        "=== BFT validator failure integration test (ports {}-{}) ===",
        port_base(),
        port_base() + 103
    );

    let mut nodes: Vec<Child> = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        thread::sleep(Duration::from_millis(400));
    }
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }
    eprintln!("All 4 validators online");

    wait_until(
        "consensus produces first finalized block",
        || rpc_get_status(rpc(0)).map(|(h, _)| h >= 1).unwrap_or(false),
        Duration::from_secs(90),
    );

    wait_until(
        "all validators share the same finalized height",
        || {
            let heights: Vec<u64> = (0..4u8)
                .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
                .collect();
            heights.len() == 4 && heights.iter().all(|h| *h == heights[0]) && heights[0] >= 3
        },
        Duration::from_secs(60),
    );

    let addr0 = Address::from_public_key(&dev_keypair(0).public.0);
    let addr1 = Address::from_public_key(&dev_keypair(1).public.0);

    submit_transfer(0, 1, 100, rpc(0));
    let bal0_after_tx1 = DEV_GENESIS_BALANCE - 100;
    let bal1_after_tx1 = DEV_GENESIS_BALANCE + 100;

    wait_until(
        "first transfer finalizes on all validators",
        || {
            (0..4u8).all(|id| {
                rpc_get_balance(rpc(id), addr0).ok() == Some(bal0_after_tx1)
                    && rpc_get_balance(rpc(id), addr1).ok() == Some(bal1_after_tx1)
            })
        },
        Duration::from_secs(120),
    );
    eprintln!("Phase 1 complete: transfer finalized on all 4 validators");

    stop_child(nodes.remove(3));
    thread::sleep(Duration::from_secs(2));
    eprintln!("Validator 3 killed");

    wait_until(
        "surviving validators aligned after failure",
        || {
            let heights: Vec<u64> = (0..3u8)
                .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
                .collect();
            heights.len() == 3 && heights.iter().all(|h| *h == heights[0])
        },
        Duration::from_secs(60),
    );

    submit_transfer(0, 1, 50, rpc(0));
    let bal0_final = bal0_after_tx1 - 50;
    let bal1_final = bal1_after_tx1 + 50;

    wait_until(
        "second transfer finalizes on surviving quorum",
        || {
            (0..3u8).all(|id| {
                rpc_get_balance(rpc(id), addr0).ok() == Some(bal0_final)
                    && rpc_get_balance(rpc(id), addr1).ok() == Some(bal1_final)
            })
        },
        Duration::from_secs(120),
    );

    let (_, root0) = rpc_get_status(rpc(0)).unwrap();
    let (_, root1) = rpc_get_status(rpc(1)).unwrap();
    let (_, root2) = rpc_get_status(rpc(2)).unwrap();
    assert_eq!(root0, root1);
    assert_eq!(root1, root2);
    for id in 0..3u8 {
        assert_eq!(rpc_get_balance(rpc(id), addr0).unwrap(), bal0_final);
        assert_eq!(rpc_get_balance(rpc(id), addr1).unwrap(), bal1_final);
    }
    eprintln!("Phase 2 complete: 3/4 quorum finalized with identical state");

    nodes.push(spawn_node(3));
    wait_rpc_ready(rpc(3), Duration::from_secs(30));
    eprintln!("Validator 3 restarted");

    wait_until(
        "restarted validator catches up",
        || {
            rpc_get_balance(rpc(3), addr1)
                .map(|b| b == bal1_final)
                .unwrap_or(false)
                && rpc_get_status(rpc(3))
                    .map(|(_, r)| r == root0)
                    .unwrap_or(false)
        },
        Duration::from_secs(90),
    );

    assert_eq!(rpc_get_balance(rpc(3), addr0).unwrap(), bal0_final);
    assert_eq!(rpc_get_balance(rpc(3), addr1).unwrap(), bal1_final);
    eprintln!("Phase 3 complete: restarted validator matches finalized state");

    for child in nodes {
        stop_child(child);
    }
    cleanup_old_nodes();

    eprintln!("=== BFT liveness + finality + catch-up: PASSED ===");
}
