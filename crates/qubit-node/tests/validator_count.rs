//! End-to-end: a network whose validator set is not the default four.
//!
//! Seven validators (dev keys) must form a chain, keep finalizing with two of
//! them stopped (quorum is five of seven), agree on state at a shared height,
//! and stop at three down. This is the check that nothing in the node layer
//! still assumes four validators.
//!
//! Run explicitly:
//!   cargo test -p qubit-node --release --test validator_count -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_node::rpc::rpc_get_status;

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const VALIDATORS: u8 = 7;

fn port_base() -> u16 {
    // A band of its own, clear of the other e2e suites.
    31000 + ((std::process::id() % 500) as u16)
}

fn gossip_addr(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, port_base() + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(LOCALHOST, port_base() + 100 + id as u16)
}

fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-count-{}", std::process::id()))
}

fn seeds_except(id: u8) -> String {
    (0..VALIDATORS)
        .filter(|&p| p != id)
        .map(|p| format!("{p}@{}", gossip_addr(p)))
        .collect::<Vec<_>>()
        .join(",")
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
            "--bootstrap-peers",
            &seeds_except(id),
            "--data-dir",
            data_dir().to_str().unwrap(),
            "--dev-keys",
            "--dev-validators",
            &VALIDATORS.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn validator {id}: {e}"))
}

fn height(id: u8) -> Option<u64> {
    rpc_get_status(rpc(id)).ok().map(|(h, _)| h)
}

/// Waits until every listed node is at or past `target`.
fn wait_for_height(ids: &[u8], target: u64, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if ids
            .iter()
            .all(|&id| height(id).is_some_and(|h| h >= target))
        {
            return true;
        }
        thread::sleep(Duration::from_millis(300));
    }
    false
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn max_height(ids: &[u8]) -> u64 {
    ids.iter().filter_map(|&id| height(id)).max().unwrap_or(0)
}

#[test]
#[ignore = "spawns seven node processes; run explicitly"]
fn seven_validators_finalize_survive_two_failures_and_stop_at_three() {
    let _ = std::fs::remove_dir_all(data_dir());
    let mut nodes: Vec<Child> = (0..VALIDATORS).map(spawn_node).collect();
    let all: Vec<u8> = (0..VALIDATORS).collect();

    let result = std::panic::catch_unwind(|| {
        assert!(
            wait_for_height(&all, 5, Duration::from_secs(120)),
            "seven validators did not all reach height 5"
        );

        // They agree on the state at one shared height.
        let shared = all.iter().filter_map(|&id| height(id)).min().unwrap();
        let roots: Vec<_> = all
            .iter()
            .filter_map(|&id| rpc_get_status(rpc(id)).ok())
            .filter(|(h, _)| *h == shared)
            .map(|(_, root)| root)
            .collect();
        assert!(roots.windows(2).all(|w| w[0] == w[1]), "state roots differ");
    });
    if result.is_err() {
        nodes.iter_mut().for_each(stop);
        let _ = std::fs::remove_dir_all(data_dir());
        panic!("see output above");
    }

    // Two down: five of seven is still a quorum, so the rest keep going.
    stop(&mut nodes[5]);
    stop(&mut nodes[6]);
    let up: Vec<u8> = (0..5).collect();
    let before = max_height(&up);
    let progressed = wait_for_height(&up, before + 3, Duration::from_secs(120));

    // A third down: four of seven is below quorum, so nothing more finalizes.
    stop(&mut nodes[4]);
    let remaining: Vec<u8> = (0..4).collect();
    thread::sleep(Duration::from_secs(5));
    let settled = max_height(&remaining);
    thread::sleep(Duration::from_secs(20));
    let after = max_height(&remaining);

    nodes.iter_mut().for_each(stop);
    let _ = std::fs::remove_dir_all(data_dir());

    assert!(progressed, "five of seven should keep finalizing");
    assert!(
        after <= settled + 1,
        "three down is below quorum, yet height went {settled} -> {after}"
    );
}
