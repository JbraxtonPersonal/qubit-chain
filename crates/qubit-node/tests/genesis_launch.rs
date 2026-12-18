//! A network launched the way a real one will be: every validator generates
//! its own key, the keys go into one genesis file, and each node starts from
//! that file. No dev keys, no dev accounts. Checks the launch allocation is
//! what the tokenomics decided.
//! Run: cargo test -p qubit-node --release --test genesis_launch -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::allocation::{COIN, FOUNDER, LIQUIDITY};
use qubit_node::rpc::{rpc_get_balance, rpc_get_status};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PORT_BASE: u16 = 28000;
const VALIDATORS: u8 = 4;

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + 100 + id as u16)
}

fn dir() -> PathBuf {
    std::env::temp_dir().join(format!("qubit-genesis-launch-{}", std::process::id()))
}

fn node_bin() -> &'static str {
    env!("CARGO_BIN_EXE_qubit-node")
}

fn owner(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// Each validator makes its own key and hands over only the public line, as a
/// real operator would.
fn make_key(id: u8, key_file: &Path) -> String {
    let status = Command::new(node_bin())
        .args(["key", "generate", "--key-file"])
        .arg(key_file)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "key generate");
    let out = Command::new(node_bin())
        .args(["key", "export-pubkey", "--key-file"])
        .arg(key_file)
        .args(["--id", &id.to_string()])
        .output()
        .unwrap();
    assert!(out.status.success(), "export-pubkey");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .find(|l| l.contains("dsa="))
        .expect("a validator-set line")
        .trim()
        .to_string()
}

fn spawn(id: u8, genesis: &Path) -> Child {
    let seeds = (0..VALIDATORS)
        .filter(|&p| p != id)
        .map(|p| format!("{p}@{}", gossip_addr(p)))
        .collect::<Vec<_>>()
        .join(",");
    Command::new(node_bin())
        .args(["--id", &id.to_string()])
        .args(["--listen", &gossip_addr(id).to_string()])
        .args(["--rpc", &rpc(id).to_string()])
        .args(["--bootstrap-peers", &seeds])
        .arg("--data-dir")
        .arg(dir().join(format!("data{id}")))
        .arg("--key-file")
        .arg(dir().join(format!("key{id}")))
        .arg("--genesis")
        .arg(genesis)
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(300));
    }
}

#[test]
#[ignore]
fn a_network_starts_from_a_genesis_file_with_the_decided_allocation() {
    let _ = std::fs::remove_dir_all(dir());
    std::fs::create_dir_all(dir()).unwrap();

    let mut text = String::from("network qubit-launch-test\n");
    for (n, name) in ["liquidity", "treasury", "founder", "awards", "reserve"]
        .iter()
        .enumerate()
    {
        text.push_str(&format!("owner {name} {}\n", owner(n as u8 + 1)));
    }
    for id in 0..VALIDATORS {
        let line = make_key(id, &dir().join(format!("key{id}")));
        text.push_str(&format!("validator {line}\n"));
    }
    let genesis = dir().join("genesis.txt");
    std::fs::write(&genesis, text).unwrap();

    // Every operator can check the file before starting anything.
    let check = Command::new(node_bin())
        .args(["genesis", "check"])
        .arg(&genesis)
        .output()
        .unwrap();
    assert!(check.status.success(), "genesis check");
    assert!(String::from_utf8_lossy(&check.stdout).contains("genesis block"));

    let mut nodes: Vec<Child> = (0..VALIDATORS).map(|id| spawn(id, &genesis)).collect();
    wait_until("nodes to start", Duration::from_secs(60), || {
        (0..VALIDATORS).all(|id| rpc_get_status(rpc(id)).is_ok())
    });
    wait_until("blocks to advance", Duration::from_secs(90), || {
        (0..VALIDATORS).all(|id| {
            rpc_get_status(rpc(id))
                .map(|(h, _)| h >= 4)
                .unwrap_or(false)
        })
    });

    let balance = |n: u8| {
        let who = Address::from_hex(&owner(n)).unwrap();
        rpc_get_balance(rpc(0), who).unwrap()
    };
    // 5% of the liquidity pool is spendable at once; the rest vests per
    // block, so a few blocks in the balance is just above the opening amount
    // and nowhere near a day's release (about 260k coins).
    let liquidity = balance(1);
    assert!(liquidity >= LIQUIDITY / 20, "{liquidity}");
    assert!(liquidity < LIQUIDITY / 20 + 100_000 * COIN, "{liquidity}");
    // The founder's allocation vests per block, so some has been released and
    // issuance may have been added on top; it can never exceed the allocation.
    let founder = balance(3);
    assert!(
        founder > 0 && founder <= FOUNDER + 1_000_000 * COIN,
        "{founder}"
    );

    for node in &mut nodes {
        let _ = node.kill();
        let _ = node.wait();
    }
    let _ = std::fs::remove_dir_all(dir());
}
