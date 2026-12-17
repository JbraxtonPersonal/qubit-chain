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
use qubit_node::rpc::{
    rpc_get_account, rpc_get_balance, rpc_get_block, rpc_get_consensus_debug, rpc_get_status,
    rpc_submit_tx,
};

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

/// Per-process durable-state dir, wiped at each test boundary so persistence
/// never leaks state between runs (fresh genesis, as before persistence).
fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-failure-{}", std::process::id()))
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
    wait_until_with_diag(desc, timeout, |_| {}, condition);
}

fn wait_until_with_diag<F, D>(desc: &str, timeout: Duration, mut on_poll: D, mut condition: F)
where
    F: FnMut() -> bool,
    D: FnMut(f64),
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
            on_poll(start.elapsed().as_secs_f64());
            last_log = Instant::now();
        }
        thread::sleep(Duration::from_millis(500));
    }
    on_poll(timeout.as_secs_f64());
    panic!("timed out waiting for: {desc} after {:?}", timeout);
}

fn step_name(step: u8) -> &'static str {
    match step {
        0 => "Propose",
        1 => "Prevote",
        2 => "Precommit",
        3 => "Commit",
        _ => "?",
    }
}

fn diagnose_phase2(d: &qubit_node::rpc::ConsensusDebugView, id: u8) -> String {
    let mut issues: Vec<String> = Vec::new();
    if d.absent_count == 0 {
        issues.push("v3 not marked absent".into());
    }
    if !d.has_proposal && d.step >= 1 {
        issues.push("no local proposal".into());
    }
    if d.mempool_len > 0 && d.has_proposal && d.proposal_txs == 0 {
        issues.push("proposal missing mempool txs".into());
    }
    if d.precommit_count < d.quorum as u32 && d.step >= 2 {
        issues.push(format!(
            "missing precommits (have {} need {})",
            d.precommit_count, d.quorum
        ));
    }
    if d.block_precommits >= d.quorum as u32 && !d.has_proposal {
        issues.push("BLOCK PRECOMMIT QUORUM but no proposal (cannot finalize)".into());
    }
    if d.block_precommits >= d.quorum as u32 && d.has_proposal && d.proposal_txs == 0 {
        issues.push("block precommit quorum on empty proposal".into());
    }
    if d.nil_precommits >= d.quorum as u32 && d.block_precommits > 0 {
        issues.push("split precommits (nil + block)".into());
    }
    if d.block_prevotes > 0 && d.nil_prevotes > 0 && d.block_prevotes < d.quorum as u32 {
        issues.push("split prevotes (block + nil)".into());
    }
    if id != d.expected_proposer && d.step == 0 && d.mempool_len > 0 {
        issues.push("waiting on proposer".into());
    }
    if issues.is_empty() {
        format!("v{id}: no obvious stall signature")
    } else {
        format!("v{id}: {}", issues.join("; "))
    }
}

fn snapshot_survivors(label: &str, addr0: Address, addr1: Address) {
    eprintln!("\n--- {label} ---");
    let mut roots = Vec::new();
    let mut views = Vec::new();
    for id in 0..3u8 {
        let (fin_h, root) = rpc_get_status(rpc(id)).unwrap_or((0, [0u8; 32]));
        roots.push(root);
        let b0 = rpc_get_balance(rpc(id), addr0).unwrap_or(0);
        let b1 = rpc_get_balance(rpc(id), addr1).unwrap_or(0);
        let (_, nonce) = rpc_get_account(rpc(id), addr0).unwrap_or((0, 0));
        let dbg = rpc_get_consensus_debug(rpc(id)).ok();
        if let Some(d) = dbg {
            views.push((id, d));
            eprintln!(
                "  v{id}: fin={fin_h} live={} round={} step={}({}) proposer=v{} absent={} quorum={}",
                d.live_height,
                d.round,
                d.step,
                step_name(d.step),
                d.expected_proposer,
                d.absent_count,
                d.quorum,
            );
            eprintln!(
                "        mempool={} proposal={} prop_txs={} prevotes={}/{} nil_pv={} precommits={}/{} nil_pc={}",
                d.mempool_len,
                d.has_proposal,
                d.proposal_txs,
                d.block_prevotes,
                d.prevote_count,
                d.nil_prevotes,
                d.block_precommits,
                d.precommit_count,
                d.nil_precommits,
            );
            eprintln!(
                "        bal0={b0} bal1={b1} nonce={nonce} root={:02x}{:02x}{:02x}{:02x}",
                root[0], root[1], root[2], root[3]
            );
            eprintln!("        >> {}", diagnose_phase2(&d, id));
        } else {
            eprintln!("  v{id}: RPC debug unavailable");
        }
    }
    let roots_match = roots.windows(2).all(|w| w[0] == w[1]);
    eprintln!(
        "  state_roots_match={roots_match} heights={:?}",
        (0..3u8)
            .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
            .collect::<Vec<_>>()
    );
    if views.len() == 3 {
        let rounds: Vec<_> = views.iter().map(|(_, d)| d.round).collect();
        let steps: Vec<_> = views.iter().map(|(_, d)| d.step).collect();
        if rounds[0] != rounds[1] || rounds[1] != rounds[2] {
            eprintln!("  ** ROUND DESYNC: {rounds:?}");
        }
        if steps[0] != steps[1] || steps[1] != steps[2] {
            eprintln!(
                "  ** STEP DESYNC: {:?} (names: {:?})",
                steps,
                steps.iter().map(|s| step_name(*s)).collect::<Vec<_>>()
            );
        }
    }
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
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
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
    snapshot_survivors("after tx2 submit", addr0, addr1);

    wait_until_with_diag(
        "second transfer finalizes on surviving quorum",
        Duration::from_secs(120),
        |_| snapshot_survivors("phase2 poll", addr0, addr1),
        || {
            (0..3u8).all(|id| {
                rpc_get_balance(rpc(id), addr0).ok() == Some(bal0_final)
                    && rpc_get_balance(rpc(id), addr1).ok() == Some(bal1_final)
            })
        },
    );

    // Status reports each node's durable head, which can differ by a block for a
    // moment, so wait for the three to agree rather than sampling once.
    wait_until_with_diag(
        "surviving validators report the same state root",
        Duration::from_secs(30),
        |_| {},
        || {
            let roots: Vec<_> = (0..3u8)
                .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(_, r)| r))
                .collect();
            roots.len() == 3 && roots[0] == roots[1] && roots[1] == roots[2]
        },
    );
    let (_, root0) = rpc_get_status(rpc(0)).unwrap();
    for id in 0..3u8 {
        assert_eq!(rpc_get_balance(rpc(id), addr0).unwrap(), bal0_final);
        assert_eq!(rpc_get_balance(rpc(id), addr1).unwrap(), bal1_final);
    }
    eprintln!("Phase 2 complete: 3/4 quorum finalized with identical state");

    nodes.push(spawn_node(3));
    wait_rpc_ready(rpc(3), Duration::from_secs(30));
    let (v3h0, v3r0) = rpc_get_status(rpc(3)).unwrap_or((0, [0u8; 32]));
    let (s0h, _) = rpc_get_status(rpc(0)).unwrap_or((0, [0u8; 32]));
    eprintln!(
        "Validator 3 restarted: v3 fin={v3h0} root={:02x}{:02x}{:02x}{:02x} | survivor0 fin={s0h} target_root={:02x}{:02x}{:02x}{:02x}",
        v3r0[0], v3r0[1], v3r0[2], v3r0[3], root0[0], root0[1], root0[2], root0[3]
    );

    wait_until_with_diag(
        "restarted validator catches up",
        Duration::from_secs(90),
        |_| {
            let (h, r) = rpc_get_status(rpc(3)).unwrap_or((0, [0u8; 32]));
            let b1 = rpc_get_balance(rpc(3), addr1).unwrap_or(0);
            eprintln!(
                "  v3 catch-up: fin={h} root={:02x}{:02x}{:02x}{:02x} bal1={b1} (want bal1={bal1_final})",
                r[0], r[1], r[2], r[3]
            );
        },
        || {
            // The chain keeps producing blocks (and the absent validator's
            // downtime keeps changing the root) while this runs, so compare the
            // same block on both nodes instead of a root captured earlier.
            let balance_ok = rpc_get_balance(rpc(3), addr1)
                .map(|b| b == bal1_final)
                .unwrap_or(false);
            let Ok((height, _)) = rpc_get_status(rpc(3)) else {
                return false;
            };
            let same_block = |h: u64| match (rpc_get_block(rpc(3), h), rpc_get_block(rpc(0), h)) {
                (Ok(Some(a)), Ok(Some(b))) => a.hash() == b.hash(),
                _ => false,
            };
            balance_ok && height >= s0h && same_block(height)
        },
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
