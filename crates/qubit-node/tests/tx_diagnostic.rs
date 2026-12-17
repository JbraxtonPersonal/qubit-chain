//! One-shot diagnostic: why don't transfers finalize across validators?
//! Run: cargo test -p qubit-node --release --test tx_diagnostic -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::genesis::DEV_GENESIS_BALANCE;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_node::rpc::{
    rpc_get_account, rpc_get_balance, rpc_get_block, rpc_get_status, rpc_submit_tx,
};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PORT_BASE: u16 = 25000;

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + 100 + id as u16)
}

fn peers_except(id: u8) -> String {
    (0..4u8)
        .filter(|&p| p != id)
        .map(|p| gossip_addr(p).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Per-process durable-state dir so a node never starts from chain data a
/// previous test left behind.
fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-txdiag-{}", std::process::id()))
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
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn snapshot(label: &str, addr0: Address, addr1: Address) {
    eprintln!("\n--- {label} ---");
    for id in 0..4u8 {
        let (height, root) = rpc_get_status(rpc(id)).unwrap_or((0, [0u8; 32]));
        let b0 = rpc_get_balance(rpc(id), addr0).unwrap_or(0);
        let b1 = rpc_get_balance(rpc(id), addr1).unwrap_or(0);
        let tx_in_recent = (height.saturating_sub(2)..=height)
            .filter_map(|h| rpc_get_block(rpc(id), h).ok().flatten())
            .map(|b| b.transactions.len())
            .sum::<usize>();
        eprintln!(
            "v{id}: height={height} root={:02x}{:02x}{:02x}{:02x}.. addr0={b0} addr1={b1} recent_tx_count={tx_in_recent}",
            root[0], root[1], root[2], root[3]
        );
    }
}

#[test]
#[ignore]
fn diagnose_transfer_finalization() {
    let _ = std::fs::remove_dir_all(data_dir());
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "qubit-node.exe", "/T"])
        .status();
    thread::sleep(Duration::from_secs(1));

    let mut nodes = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        thread::sleep(Duration::from_millis(300));
    }

    let start = Instant::now();
    loop {
        if (0..4u8).all(|id| rpc_get_status(rpc(id)).is_ok()) {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "nodes failed to start"
        );
        thread::sleep(Duration::from_millis(200));
    }

    let addr0 = Address::from_public_key(&dev_keypair(0).public.0);
    let addr1 = Address::from_public_key(&dev_keypair(1).public.0);

    let t0 = Instant::now();
    while rpc_get_status(rpc(0)).map(|(h, _)| h >= 1).unwrap_or(false) == false {
        assert!(t0.elapsed() < Duration::from_secs(90));
        thread::sleep(Duration::from_millis(500));
    }
    eprintln!("consensus alive in {:.1}s", t0.elapsed().as_secs_f64());
    snapshot("after empty blocks", addr0, addr1);

    // Wait until all validators share the same finalized height (avoid forked submit).
    let align_start = Instant::now();
    while align_start.elapsed() < Duration::from_secs(30) {
        let heights: Vec<u64> = (0..4u8)
            .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
            .collect();
        if heights.len() == 4 {
            let min = *heights.iter().min().unwrap();
            let max = *heights.iter().max().unwrap();
            if min == max && min >= 3 {
                eprintln!("validators aligned at height {min}");
                break;
            }
        }
        thread::sleep(Duration::from_millis(500));
    }

    // submit tx
    let sender = dev_keypair(0);
    let (_, nonce) = rpc_get_account(rpc(0), addr0).unwrap();
    let tx_body = Transaction::transfer(sender.public.0, addr1, 100, nonce);
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };
    rpc_submit_tx(rpc(0), &signed).expect("submit v0");
    eprintln!("tx submitted to validator 0 only (nonce={nonce})");

    let expected1 = DEV_GENESIS_BALANCE + 100;
    let poll_start = Instant::now();
    while poll_start.elapsed() < Duration::from_secs(60) {
        snapshot(
            &format!("t+{:.0}s", poll_start.elapsed().as_secs_f64()),
            addr0,
            addr1,
        );
        let any = (0..4u8).any(|id| rpc_get_balance(rpc(id), addr1).ok() == Some(expected1));
        let all = (0..4u8).all(|id| rpc_get_balance(rpc(id), addr1).ok() == Some(expected1));
        if all {
            eprintln!(
                "\nRESULT: all validators finalized tx in {:.1}s",
                poll_start.elapsed().as_secs_f64()
            );
            break;
        }
        if any {
            eprintln!("  (partial: at least one validator has updated balance)");
        }
        thread::sleep(Duration::from_secs(5));
    }

    if !(0..4u8).all(|id| rpc_get_balance(rpc(id), addr1).ok() == Some(expected1)) {
        eprintln!("\nRESULT: CODE BUG — tx did not finalize on all validators within 30s");
        // check if height is still advancing
        let h0a = rpc_get_status(rpc(0)).map(|(h, _)| h).unwrap_or(0);
        thread::sleep(Duration::from_secs(5));
        let h0b = rpc_get_status(rpc(0)).map(|(h, _)| h).unwrap_or(0);
        eprintln!(
            "height advance in 5s on v0: {h0a} -> {h0b} (stuck={})",
            h0b == h0a
        );
    }

    for mut c in nodes {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "qubit-node.exe", "/T"])
        .status();
}
