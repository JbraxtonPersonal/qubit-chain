//! Four real node processes cross the switch from the fixed validator set to
//! the open one (protocol version 2) and keep finalizing, with a transfer
//! before the switch and another after it.
//! Run: cargo test -p qubit-node --release --test staking_switch -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::genesis::DEV_GENESIS_BALANCE;
use qubit_core::protocol::STAKING_VERSION;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_node::rpc::{
    rpc_get_account, rpc_get_balance, rpc_get_block, rpc_get_status, rpc_submit_tx,
};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PORT_BASE: u16 = 26000;
/// First height on the open set, and its epoch length: small so the test also
/// crosses an epoch boundary on the new rules.
const STAKING_FROM: u64 = 8;
const EPOCH_BLOCKS: u64 = 5;

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, PORT_BASE + 100 + id as u16)
}

fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-staking-switch-{}", std::process::id()))
}

fn spawn_node(id: u8) -> Child {
    let peers = (0..4u8)
        .filter(|&p| p != id)
        .map(|p| gossip_addr(p).to_string())
        .collect::<Vec<_>>()
        .join(",");
    Command::new(env!("CARGO_BIN_EXE_qubit-node"))
        .args([
            "--id",
            &id.to_string(),
            "--listen",
            &gossip_addr(id).to_string(),
            "--rpc",
            &rpc(id).to_string(),
            "--peers",
            &peers,
            "--data-dir",
            data_dir().to_str().unwrap(),
            "--dev-keys",
            // Dev keys default to no pacing, and at a dozen blocks a second the
            // first transfer could miss the old-rules window below by luck.
            "--min-block-seconds",
            "2",
            "--staking-from",
            &STAKING_FROM.to_string(),
            "--epoch-blocks",
            &EPOCH_BLOCKS.to_string(),
        ])
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

/// Run the wallet binary against node 0 and return what it printed.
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

fn send(from_seed: u8, to: Address, amount: u64) {
    let sender = dev_keypair(from_seed);
    let from = Address::from_public_key(&sender.public.0);
    let (_, nonce) = rpc_get_account(rpc(0), from).unwrap();
    let mut body = Transaction::transfer(sender.public.0, to, amount as _, nonce);
    // From version 2 every transaction pays the base fee, so ask the node what
    // it is and leave room for it to rise.
    let info = qubit_node::rpc::rpc_get_chain_info(rpc(0)).unwrap();
    if info.protocol_version >= STAKING_VERSION {
        body.fee_cap = info.base_fee * 2;
    }
    let sig = sender.sign(&body.signing_bytes(&qubit_core::dev_chain_id()));
    rpc_submit_tx(
        rpc(0),
        &SignedTransaction {
            tx: body,
            signature: sig.0,
        },
    )
    .expect("submit");
}

#[test]
#[ignore]
fn four_processes_cross_into_the_open_validator_set() {
    let _ = std::fs::remove_dir_all(data_dir());
    let mut nodes: Vec<Child> = (0..4u8).map(spawn_node).collect();

    wait_until("nodes to start", Duration::from_secs(60), || {
        (0..4u8).all(|id| rpc_get_status(rpc(id)).is_ok())
    });
    wait_until("height 3", Duration::from_secs(90), || {
        (0..4u8).all(|id| height(id) >= 3)
    });

    // Staking is refused up front while the network is still on version 1.
    let early = wallet(&["bond", "--dev-validator", "0", "--amount", "1"]).unwrap_err();
    assert!(early.contains("staking starts at version 2"), "{early}");

    let to = Address::from_public_key(&dev_keypair(1).public.0);
    send(0, to, 100);
    let after_first = DEV_GENESIS_BALANCE + 100;
    wait_until(
        "transfer before the switch",
        Duration::from_secs(60),
        || (0..4u8).all(|id| rpc_get_balance(rpc(id), to).ok() == Some(after_first)),
    );
    assert!(
        (0..4u8).all(|id| height(id) < STAKING_FROM + 3),
        "the first transfer should land on the old rules"
    );

    // Two epochs past the switch.
    let target = STAKING_FROM + 2 * EPOCH_BLOCKS + 2;
    wait_until("the open set to run", Duration::from_secs(180), || {
        (0..4u8).all(|id| height(id) >= target)
    });

    // Blocks carry the version their height calls for, on every node.
    for id in 0..4u8 {
        for (h, want) in [(STAKING_FROM - 1, 1), (STAKING_FROM, 2), (target, 2)] {
            let block = rpc_get_block(rpc(id), h).unwrap().expect("block exists");
            assert_eq!(block.header.protocol_version, want, "node {id} height {h}");
        }
    }

    send(0, to, 7);
    let after_second = after_first + 7;
    wait_until("transfer after the switch", Duration::from_secs(60), || {
        (0..4u8).all(|id| rpc_get_balance(rpc(id), to).ok() == Some(after_second))
    });

    // Staking from the wallet: fund validator 0's own account, top up its
    // bond, then start withdrawing part of it.
    let validator =
        Address::from_public_key(&qubit_core::validator_keys::validator_public_key(0).0);
    let stake_of = |label: &str| -> (u128, u128) {
        let text = wallet(&["stake", "--dev-validator", "0"]).unwrap();
        let read = |name: &str| -> u128 {
            text.lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap_or_else(|| panic!("{label}: no '{name}' in {text}"))
                .trim()
                .parse()
                .unwrap()
        };
        (read("bonded "), read("unbonding "))
    };
    let (bonded_before, _) = stake_of("before");

    send(0, validator, 200_000);
    wait_until("validator funded", Duration::from_secs(60), || {
        rpc_get_balance(rpc(0), validator).ok() == Some(200_000)
    });
    wallet(&["bond", "--dev-validator", "0", "--amount", "100000"]).unwrap();
    wait_until("top-up to land", Duration::from_secs(60), || {
        stake_of("bond").0 == bonded_before + 100_000
    });
    // The bond left, and the flat minimum fee (10 on a dev network) was burned
    // on top of it. Blocks are nearly empty, so the fee has not risen.
    assert_eq!(
        rpc_get_balance(rpc(0), validator).unwrap(),
        100_000 - qubit_core::FeeParams::DEV.min_base_fee
    );

    // A cap below the base fee is refused by the node, and costs nothing.
    let before_refusal = rpc_get_balance(rpc(0), validator).unwrap();
    let refused = wallet(&[
        "send",
        "--dev-validator",
        "0",
        "--to",
        &to.to_hex(),
        "--value",
        "1",
        "--fee-cap",
        "1",
    ])
    .unwrap_err();
    assert!(refused.contains("FeeCapBelowBaseFee"), "{refused}");
    assert_eq!(rpc_get_balance(rpc(0), validator).unwrap(), before_refusal);

    wallet(&["unbond", "--dev-validator", "0", "--amount", "40000"]).unwrap();
    wait_until("unbond to start", Duration::from_secs(60), || {
        stake_of("unbond").1 == 40_000
    });
    assert_eq!(stake_of("after").0, bonded_before + 60_000);

    // Still moving: the chain did not just stall after the last transfer.
    let before = height(0);
    wait_until("more blocks", Duration::from_secs(60), || {
        height(0) > before
    });

    for mut node in nodes.drain(..) {
        let _ = node.kill();
        let _ = node.wait();
    }
    let _ = std::fs::remove_dir_all(data_dir());
}
