//! A node that was never a genesis validator joins the running network: it
//! gets coins, bonds through the wallet, syncs, is picked up by the next epoch
//! and starts signing commits. Real processes, real wallet binary.
//! Run: cargo test -p qubit-node --release --test validator_join -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_core::validator_keys::validator_public_key;
use qubit_node::rpc::{
    rpc_get_account, rpc_get_balance, rpc_get_block, rpc_get_chain_info, rpc_get_status,
    rpc_submit_tx,
};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PORT_BASE: u16 = 27000;
const EPOCH_BLOCKS: u64 = 5;
/// What each genesis validator has bonded; the joiner matches it so its vote
/// weighs the same.
const STAKE: u128 = 100_000;
const JOINER: u8 = 4;

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + 100 + id as u16)
}

fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-validator-join-{}", std::process::id()))
}

/// Genesis validators find each other by seat. The joiner is not in the set,
/// so it names its seeds explicitly.
fn spawn_node(id: u8) -> Child {
    let seeds = (0..4u8)
        .filter(|&p| p != id)
        .map(|p| format!("{p}@{}", gossip_addr(p)))
        .collect::<Vec<_>>()
        .join(",");
    let mut args = vec![
        "--id".to_string(),
        id.to_string(),
        "--listen".into(),
        gossip_addr(id).to_string(),
        "--rpc".into(),
        rpc(id).to_string(),
        "--bootstrap-peers".into(),
        seeds,
        "--data-dir".into(),
        data_dir().to_str().unwrap().into(),
        "--dev-keys".into(),
        "--staking-from".into(),
        "1".into(),
        "--epoch-blocks".into(),
        EPOCH_BLOCKS.to_string(),
    ];
    if id == JOINER {
        args.push("--join".into());
    }
    Command::new(env!("CARGO_BIN_EXE_qubit-node"))
        .args(&args)
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn wallet(args: &[&str]) -> Result<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_qubit-node"))
        .arg("wallet")
        .args(args)
        .args(["--rpc", &rpc(0).to_string()])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

fn height(id: u8) -> u64 {
    rpc_get_status(rpc(id)).map(|(h, _)| h).unwrap_or(0)
}

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(300));
    }
}

fn status_line(label: &str) -> String {
    wallet(&["stake", "--dev-validator", "4"]).unwrap_or_else(|e| panic!("{label}: {e}"))
}

#[test]
#[ignore]
fn a_new_validator_bonds_syncs_and_starts_signing() {
    let _ = std::fs::remove_dir_all(data_dir());
    let mut nodes: Vec<Child> = (0..4u8).map(spawn_node).collect();
    wait_until("genesis nodes to start", Duration::from_secs(60), || {
        (0..4u8).all(|id| rpc_get_status(rpc(id)).is_ok())
    });
    wait_until("height 3", Duration::from_secs(90), || {
        (0..4u8).all(|id| height(id) >= 3)
    });
    let info = rpc_get_chain_info(rpc(0)).unwrap();
    assert_eq!(info.protocol_version, 2, "this network starts on staking");

    // The joiner starts now, as a follower: it has no seat and no coins yet.
    nodes.push(spawn_node(JOINER));
    wait_until(
        "joiner to follow the chain",
        Duration::from_secs(90),
        || height(JOINER) >= height(0).saturating_sub(2) && height(JOINER) >= 5,
    );
    assert!(
        status_line("before").contains("not registered"),
        "no seat before bonding"
    );

    // Fund the joiner's own key from a dev account, then bond through the wallet.
    let joiner_addr = Address::from_public_key(&validator_public_key(JOINER).0);
    let sender = dev_keypair(0);
    let (_, nonce) = rpc_get_account(rpc(0), Address::from_public_key(&sender.public.0)).unwrap();
    let mut body = Transaction::transfer(sender.public.0, joiner_addr, 200_000, nonce);
    // This network starts on staking, so the transfer pays the base fee too.
    body.fee_cap = info.base_fee * 2;
    let sig = sender.sign(&body.signing_bytes(&info.chain_id));
    rpc_submit_tx(
        rpc(0),
        &SignedTransaction {
            tx: body,
            signature: sig.0,
        },
    )
    .unwrap();
    wait_until("joiner funded", Duration::from_secs(60), || {
        rpc_get_balance(rpc(0), joiner_addr).ok() == Some(200_000)
    });
    wallet(&[
        "bond",
        "--dev-validator",
        "4",
        "--amount",
        &STAKE.to_string(),
    ])
    .unwrap();

    // The next epoch boundary seats it.
    wait_until("joiner to become active", Duration::from_secs(120), || {
        status_line("wait").contains("status active")
    });

    // Its signature shows up in commits once it holds the seat. Seats are in
    // key order within an epoch.
    let mut keys: Vec<_> = (0..5u8).map(|i| validator_public_key(i).0).collect();
    keys.sort_unstable();
    let seat = keys
        .iter()
        .position(|k| *k == validator_public_key(JOINER).0)
        .unwrap() as u8;
    let start = height(0);
    wait_until("20 more blocks", Duration::from_secs(120), || {
        (0..5u8).all(|id| height(id) >= start + 20)
    });
    let signed = (start..=start + 20)
        .filter_map(|h| rpc_get_block(rpc(0), h).ok().flatten())
        .any(|b| b.commit_precommits.iter().any(|v| v.vote.validator == seat));
    assert!(signed, "no commit carries the joiner's signature");

    // A restart keeps the seat: the node resumes from disk, finds its key in
    // the registry and signs again.
    let mut joiner = nodes.pop().unwrap();
    let _ = joiner.kill();
    let _ = joiner.wait();
    thread::sleep(Duration::from_secs(1));
    nodes.push(spawn_node(JOINER));
    let restarted_at = height(0);
    wait_until(
        "restarted joiner to catch up",
        Duration::from_secs(90),
        || height(JOINER) >= restarted_at + 10,
    );
    let tip = height(0);
    wait_until("more blocks after restart", Duration::from_secs(90), || {
        height(0) >= tip + 15
    });
    let signed_again = (tip..=height(0))
        .filter_map(|h| rpc_get_block(rpc(0), h).ok().flatten())
        .any(|b| b.commit_precommits.iter().any(|v| v.vote.validator == seat));
    assert!(signed_again, "the restarted joiner never signed again");

    for mut node in nodes.drain(..) {
        let _ = node.kill();
        let _ = node.wait();
    }
    let _ = std::fs::remove_dir_all(data_dir());
}
