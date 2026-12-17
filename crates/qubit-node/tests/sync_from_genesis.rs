//! End-to-end: a brand-new node with zero local state syncs a long finalized
//! chain (100+ blocks) from peers, verifying each block, while the cluster keeps
//! finalizing — then survives its own restart from the synced-and-persisted data.
//!
//! Run explicitly (not part of default `cargo test --workspace`):
//!   cargo test -p qubit-node --release --test sync_from_genesis -- --ignored --nocapture
//!
//! Scenarios exercised here (per the Phase-1 sync task):
//! - Large-gap sync: after 100+ blocks exist, validator 3 is wiped to ZERO
//!   local state and must rebuild the whole finalized chain from peers.
//! - Concurrent finalization: v0/v1/v2 keep finalizing while v3 catches up.
//! - Verified replay: v3 replays every transfer (and any slashing that landed
//!   while it was away) and must reach the exact same state root.
//! - Post-sync durability: v3 restarts and resumes from its own persisted data.
//!
//! The long chain is built by the full 4-validator cluster (healthy, fast block
//! production); the "fresh node" is then produced by stopping v3, deleting its
//! durable file, and restarting it with an empty store — a faithful stand-in for
//! a brand-new / long-absent node that must sync from genesis.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_node::rpc::{rpc_get_account, rpc_get_balance, rpc_get_status, rpc_submit_tx};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Target chain length before the fresh node joins. "100+ blocks" per the task.
const SYNC_TARGET_HEIGHT: u64 = 100;

fn port_base() -> u16 {
    // Distinct band from the other e2e suites to avoid cross-test collisions.
    25000 + ((std::process::id() % 700) as u16)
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

fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-sync-{}", std::process::id()))
}

/// Delete a single validator's durable store, forcing it to boot from genesis
/// with zero local state (the "fresh node" simulation).
fn wipe_validator_store(id: u8) {
    let path = data_dir().join(format!("validator-{id}.redb"));
    match std::fs::remove_file(&path) {
        Ok(()) => eprintln!("wiped {} (v{id} will boot from genesis)", path.display()),
        Err(e) => eprintln!("note: could not remove {} ({e})", path.display()),
    }
}

fn spawn_node(id: u8) -> Child {
    let bin = env!("CARGO_BIN_EXE_qubit-node");
    let _ = std::fs::create_dir_all(data_dir());
    let log =
        std::fs::File::create(data_dir().join(format!("node-{id}.log"))).expect("create node log");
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
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn validator {id}: {e}"))
}

fn cleanup() {
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "qubit-node.exe", "/T"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    thread::sleep(Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(data_dir());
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

/// How many of the newest blocks a SIGKILLed node may have to re-fetch.
const MAX_UNPERSISTED_TAIL: u64 = 5;

fn stop_child(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn submit_transfer(from_seed: u8, to_seed: u8, value: u128, via_rpc: SocketAddr) -> bool {
    let sender = dev_keypair(from_seed);
    let sender_addr = Address::from_public_key(&sender.public.0);
    let recipient = Address::from_public_key(&dev_keypair(to_seed).public.0);
    let Ok((_, nonce)) = rpc_get_account(via_rpc, sender_addr) else {
        return false;
    };
    let tx_body = qubit_core::transaction::Transaction {
        sender: sender.public.0,
        recipient,
        value,
        nonce,
    };
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
    let signed = qubit_core::transaction::SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };
    rpc_submit_tx(via_rpc, &signed).is_ok()
}

/// Build the chain to at least `target` on the 3-validator quorum, mixing in
/// periodic transfers, and print interval diagnostics as it grows.
fn build_chain_to(target: u64) {
    let start = Instant::now();
    let mut last_reported = 0u64;
    let mut last_tx = Instant::now();
    let timeout = Duration::from_secs(600);

    loop {
        let (h, root) = rpc_get_status(rpc(0)).unwrap_or((0, [0u8; 32]));

        // Mix real transfers into the history every couple of seconds.
        if last_tx.elapsed() >= Duration::from_millis(2000) {
            submit_transfer(0, 1, 1, rpc(0));
            last_tx = Instant::now();
        }

        if h / 20 > last_reported / 20 {
            eprintln!(
                "  build: v0 finalized_height={h} root={:02x}{:02x}{:02x}{:02x} ({:.0}s)",
                root[0],
                root[1],
                root[2],
                root[3],
                start.elapsed().as_secs_f64()
            );
            last_reported = h;
        }

        if h >= target {
            eprintln!(
                "build complete: height {h} reached in {:.0}s",
                start.elapsed().as_secs_f64()
            );
            return;
        }
        if start.elapsed() > timeout {
            panic!("chain did not reach height {target} within {timeout:?} (stuck at {h})");
        }
        thread::sleep(Duration::from_millis(300));
    }
}

/// Wait until a fresh node's finalized head exactly matches a reference node's
/// head (equal height AND equal state root), showing sync progress at intervals.
fn wait_head_match(node: u8, reference: u8, min_height: u64, timeout: Duration) {
    let start = Instant::now();
    let mut last_log = Instant::now();
    loop {
        let (rh, rr) = rpc_get_status(rpc(reference)).unwrap_or((0, [0u8; 32]));
        let (nh, nr) = rpc_get_status(rpc(node)).unwrap_or((0, [0u8; 32]));

        if nh >= min_height && nh == rh && nr == rr {
            eprintln!(
                "OK: v{node} matched v{reference} at height {nh} root={:02x}{:02x}{:02x}{:02x}",
                nr[0], nr[1], nr[2], nr[3]
            );
            return;
        }
        if last_log.elapsed() >= Duration::from_secs(2) {
            eprintln!(
                "  sync: v{node} h={nh} root={:02x}{:02x}{:02x}{:02x} | v{reference} h={rh} root={:02x}{:02x}{:02x}{:02x} ({:.0}s)",
                nr[0], nr[1], nr[2], nr[3], rr[0], rr[1], rr[2], rr[3], start.elapsed().as_secs_f64()
            );
            last_log = Instant::now();
        }
        if start.elapsed() > timeout {
            panic!("v{node} failed to match v{reference} within {timeout:?} (h={nh} vs {rh})");
        }
        thread::sleep(Duration::from_millis(300));
    }
}

#[test]
#[ignore = "slow multi-process e2e; run with: cargo test -p qubit-node --release --test sync_from_genesis -- --ignored --nocapture"]
fn fresh_node_syncs_long_chain_and_survives_restart() {
    cleanup();
    eprintln!(
        "=== fresh-node long-chain sync (ports {}-{}) ===",
        port_base(),
        port_base() + 103
    );

    // Phase 1: full 4-validator cluster builds a long chain quickly and healthily.
    let mut nodes: Vec<Option<Child>> = (0..4u8).map(|id| Some(spawn_node(id))).collect();
    for id in 0..4u8 {
        thread::sleep(Duration::from_millis(300));
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }
    eprintln!("4-validator cluster online");

    build_chain_to(SYNC_TARGET_HEIGHT);

    let (target_h, target_root) = rpc_get_status(rpc(0)).unwrap();
    let addr0 = Address::from_public_key(&dev_keypair(0).public.0);
    let addr1 = Address::from_public_key(&dev_keypair(1).public.0);
    let ref_b0 = rpc_get_balance(rpc(0), addr0).unwrap();
    let ref_b1 = rpc_get_balance(rpc(0), addr1).unwrap();
    eprintln!(
        "pre-wipe snapshot: v0 height={target_h} root={:02x}{:02x}{:02x}{:02x} bal0={ref_b0} bal1={ref_b1}",
        target_root[0], target_root[1], target_root[2], target_root[3]
    );

    // Phase 2: turn v3 into a "fresh" node — stop it, delete its store, restart.
    // The remaining 3 validators keep finalizing (concurrent-sync scenario).
    eprintln!("--- wiping v3 to zero local state, restarting fresh ---");
    stop_child(nodes[3].take().unwrap());
    thread::sleep(Duration::from_secs(2));
    wipe_validator_store(3);
    nodes[3] = Some(spawn_node(3));
    wait_rpc_ready(rpc(3), Duration::from_secs(60));
    let (v3h_start, _) = rpc_get_status(rpc(3)).unwrap_or((0, [0u8; 32]));
    eprintln!("v3 restarted at finalized_height={v3h_start} (expected 0 = genesis before sync)");
    assert_eq!(
        v3h_start, 0,
        "wiped node must boot from genesis, not stale data"
    );

    // Phase 3: v3 must catch up to the (moving) head with an EXACT root match.
    wait_head_match(3, 0, SYNC_TARGET_HEIGHT, Duration::from_secs(300));

    // Balances on the freshly-synced node match the long-running node's.
    let (mh, _) = rpc_get_status(rpc(3)).unwrap();
    let s0 = rpc_get_balance(rpc(0), addr0).unwrap();
    let s1 = rpc_get_balance(rpc(0), addr1).unwrap();
    let d0 = rpc_get_balance(rpc(3), addr0).unwrap();
    let d1 = rpc_get_balance(rpc(3), addr1).unwrap();
    eprintln!("v3 synced to height {mh}: bal0={d0} bal1={d1} (v0 bal0={s0} bal1={s1})");
    assert_eq!(d0, s0, "synced balance0 mismatch");
    assert_eq!(d1, s1, "synced balance1 mismatch");

    // Phase 4: v3's synced data must persist and survive its own restart.
    eprintln!("--- restarting v3 to prove synced data is durable ---");
    let (before_h, before_root) = rpc_get_status(rpc(3)).unwrap();
    stop_child(nodes[3].take().unwrap());
    thread::sleep(Duration::from_secs(2));
    nodes[3] = Some(spawn_node(3));
    wait_rpc_ready(rpc(3), Duration::from_secs(60));

    // Immediately after restart it must resume at (at least) the persisted head
    // from local disk — not genesis — then stay matched with the cluster.
    let (resume_h, resume_root) = rpc_get_status(rpc(3)).unwrap();
    eprintln!(
        "v3 resumed at height={resume_h} root={:02x}{:02x}{:02x}{:02x} (pre-restart height={before_h} root={:02x}{:02x}{:02x}{:02x})",
        resume_root[0], resume_root[1], resume_root[2], resume_root[3],
        before_root[0], before_root[1], before_root[2], before_root[3]
    );
    // The status RPC reports the engine's in-memory head, which can be a few
    // blocks ahead of what has reached disk when the process is killed (blocks
    // fetched during catch-up are written in batches, and the chain moves several
    // blocks a second here). Losing those last blocks is safe: the node re-fetches it from peers, and the signing journal is
    // written before any vote is sent, so it cannot contradict what it signed.
    // What this test must catch is resuming from genesis or far behind.
    assert!(
        resume_h + MAX_UNPERSISTED_TAIL >= before_h,
        "v3 must resume from persisted synced data (got {resume_h}, was {before_h}), not genesis"
    );
    wait_head_match(3, 0, before_h, Duration::from_secs(120));
    eprintln!("Phase 4 complete: synced data persisted and node rejoined after restart");

    for child in nodes.into_iter().flatten() {
        stop_child(child);
    }
    cleanup();
    eprintln!("=== fresh-node long-chain sync: PASSED ===");
}
