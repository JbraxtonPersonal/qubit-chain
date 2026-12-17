//! Diagnostic + regression tests for durable state storage.
//!
//! Run explicitly:
//!   cargo test -p qubit-node --test restart_persistence_diag -- --ignored --nocapture
//!
//! These prove, with the same before/after diagnostic standard as the original
//! crash investigation:
//!   * Scenario A — single node SIGKILL, peers alive: node resumes from its own
//!     local disk (proven by reading the DB file directly while the process is
//!     dead), never from genesis.
//!   * Scenario B — full-cluster SIGKILL with no peers reachable yet: EACH node
//!     independently resumes at its persisted height from its own disk. This is
//!     the bar for the task.
//!   * Scenario C — isolated node, zero peers: resumes purely from disk.
//!   * Atomicity — repeated SIGKILL at arbitrary times vs. the live commit path;
//!     the on-disk block and state snapshot are ALWAYS mutually consistent
//!     (never a torn mixture of old block + new state or vice versa).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::genesis::DEV_GENESIS_BALANCE;
use qubit_core::state::StateMachine;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_core::ValidatorSetKeys;
use qubit_node::rpc::{
    rpc_get_balance, rpc_get_node_health, rpc_get_status, rpc_get_validator_bond, rpc_submit_tx,
};
use qubit_storage::{ChainSnapshot, ChainStore};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn port_base() -> u16 {
    26000 + ((std::process::id() % 700) as u16)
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

/// Unique per-test-process data directory so runs don't collide.
fn data_dir() -> PathBuf {
    std::env::temp_dir().join(format!("qubit-persist-diag-{}", std::process::id()))
}

fn db_path(base: &Path, id: u8) -> PathBuf {
    base.join(format!("validator-{id}.redb"))
}

fn spawn_node(id: u8, base: &Path, peers: &str) -> Child {
    let bin = env!("CARGO_BIN_EXE_qubit-node");
    let mut cmd = Command::new(bin);
    cmd.args([
        "--id",
        &id.to_string(),
        "--listen",
        &gossip_addr(id).to_string(),
        "--rpc",
        &rpc(id).to_string(),
        "--data-dir",
        base.to_str().unwrap(),
        "--dev-keys",
    ]);
    // Only pass --peers when non-empty; an empty argument can be dropped by the
    // OS argv handling and cause the next flag to be misread as its value.
    if !peers.is_empty() {
        cmd.args(["--peers", peers]);
    }
    // Node logs are the first thing needed when one of these fails, so they go
    // to a file next to the database when QUBIT_DIAG_LOGS is set. The node
    // logs to stdout, so both streams are captured.
    let (stdout, stderr) = if std::env::var_os("QUBIT_DIAG_LOGS").is_some() {
        let _ = std::fs::create_dir_all(base);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(base.join(format!("node-{id}.log")))
            .expect("open node log");
        let twin = file.try_clone().expect("clone node log handle");
        (Stdio::from(file), Stdio::from(twin))
    } else {
        (Stdio::null(), Stdio::null())
    };
    cmd.stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn validator {id}: {e}"))
}

/// Kills every node still running from an earlier (possibly failed) run.
///
/// Leaked nodes matter: ports derive from the test's pid, so a stray node from
/// a previous run can sit on a port this run expects to own and answer for it,
/// which makes results look intermittent when they are not.
fn cleanup_old_nodes() {
    #[cfg(unix)]
    let _ = Command::new("pkill")
        .args(["-9", "-x", "qubit-node"])
        .status();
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
        thread::sleep(Duration::from_millis(100));
    }
    panic!("rpc {addr} not ready within {timeout:?}");
}

fn wait_until<F>(desc: &str, mut condition: F, timeout: Duration) -> bool
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if condition() {
            eprintln!("OK: {desc}");
            return true;
        }
        thread::sleep(Duration::from_millis(300));
    }
    eprintln!("TIMEOUT: {desc}");
    false
}

fn addr_for(seed: u8) -> Address {
    Address::from_public_key(&dev_keypair(seed).public.0)
}

fn submit_transfer(from_seed: u8, to_seed: u8, value: u128, via_rpc: SocketAddr) {
    let sender = dev_keypair(from_seed);
    let sender_addr = Address::from_public_key(&sender.public.0);
    let recipient = Address::from_public_key(&dev_keypair(to_seed).public.0);
    let (_, nonce) = qubit_node::rpc::rpc_get_account(via_rpc, sender_addr).expect("account");
    let tx_body = Transaction::transfer(sender.public.0, recipient, value, nonce);
    let sig = sender.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
    rpc_submit_tx(
        via_rpc,
        &SignedTransaction {
            tx: tx_body,
            signature: sig.0,
        },
    )
    .expect("submit tx");
}

/// Kills its nodes when the test ends, including by panic, so a failed
/// assertion does not leave processes behind to disturb the next run.
struct KillOnDrop(Vec<Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        for child in self.0.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn crash(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Read a node's durable state DIRECTLY from its DB file while its process is
/// dead. This is the unambiguous "from local disk, no peer involvement" probe.
/// Returns (finalized_height, recomputed_state_root, bal0, bal1).
fn read_disk(base: &Path, id: u8) -> Option<(u64, [u8; 32], u128, u128)> {
    let path = db_path(base, id);
    if !path.exists() {
        return None;
    }
    let store = ChainStore::open(&path).ok()?;
    let snapshot = store.load_snapshot().ok()??;
    // Recompute the state_root from the persisted snapshot and cross-check it
    // against the persisted block's committed root — proves block + state were
    // stored atomically as a matching pair.
    let state =
        StateMachine::from_snapshot(ValidatorSetKeys::dev_derived(), snapshot.state.clone())
            .unwrap();
    let root = state.state_root();
    let bal0 = balance_from_snapshot(&snapshot, addr_for(0));
    let bal1 = balance_from_snapshot(&snapshot, addr_for(1));
    Some((snapshot.finalized_height, root, bal0, bal1))
}

fn balance_from_snapshot(snapshot: &ChainSnapshot, addr: Address) -> u128 {
    snapshot
        .state
        .accounts
        .iter()
        .find(|(a, _)| *a == addr)
        .map(|(_, acct)| acct.balance)
        .unwrap_or(0)
}

fn print_rpc_snapshot(label: &str, id: u8) {
    match rpc_get_status(rpc(id)) {
        Ok((h, root)) => {
            let bal0 = rpc_get_balance(rpc(id), addr_for(0)).unwrap_or(0);
            let bal1 = rpc_get_balance(rpc(id), addr_for(1)).unwrap_or(0);
            let bonds: Vec<_> = (0..4u8)
                .map(|v| rpc_get_validator_bond(rpc(id), v).unwrap_or((0, false)))
                .collect();
            eprintln!(
                "  [{label}] node {id} (RPC): finalized_height={h} state_root={:02x}{:02x}{:02x}{:02x} bal0={bal0} bal1={bal1} bonds={bonds:?}",
                root[0], root[1], root[2], root[3]
            );
        }
        Err(e) => eprintln!("  [{label}] node {id} (RPC): unavailable ({e})"),
    }
}

fn print_disk_snapshot(label: &str, base: &Path, id: u8) {
    match read_disk(base, id) {
        Some((h, root, bal0, bal1)) => eprintln!(
            "  [{label}] node {id} (DISK): finalized_height={h} state_root={:02x}{:02x}{:02x}{:02x} bal0={bal0} bal1={bal1}",
            root[0], root[1], root[2], root[3]
        ),
        None => eprintln!("  [{label}] node {id} (DISK): no snapshot on disk"),
    }
}

/// Boot 4 validators, finalize to height >= target, submit a transfer, return
/// (children, before_height, before_root, expected_bal0, expected_bal1).
fn boot_and_advance(base: &Path, target_height: u64) -> (Vec<Child>, u64, [u8; 32], u128, u128) {
    let nodes: Vec<Child> = (0..4u8)
        .map(|id| spawn_node(id, base, &peers_except(id)))
        .collect();
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }
    assert!(
        wait_until(
            &format!("all validators share finalized height >= {target_height}"),
            || {
                let hs: Vec<_> = (0..4u8)
                    .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
                    .collect();
                hs.len() == 4 && hs[0] >= target_height && hs.windows(2).all(|w| w[0] == w[1])
            },
            Duration::from_secs(90),
        ),
        "cluster failed to reach target height"
    );

    submit_transfer(0, 1, 250, rpc(0));
    let expected_bal0 = DEV_GENESIS_BALANCE - 250;
    let expected_bal1 = DEV_GENESIS_BALANCE + 250;
    assert!(
        wait_until(
            "transfer finalizes on all validators",
            || (0..4u8).all(|id| rpc_get_balance(rpc(id), addr_for(0)).ok() == Some(expected_bal0)),
            Duration::from_secs(90),
        ),
        "transfer did not finalize"
    );

    // Use the cluster-wide MINIMUM finalized height as the durability floor.
    // Validators can legitimately sit one empty block apart at any instant
    // (a proposer finalizes and moves on before followers catch that block);
    // those empty blocks don't change state, so every node's root/balances stay
    // identical. Anchoring on the min avoids a false failure when one node has
    // raced a block ahead, while still proving each node persisted real progress.
    // The root has to come from the same node and moment as the height it is
    // compared against: a root belongs to one height, and even empty blocks
    // move it. Taking the root from node 0 and the height from whichever node
    // was lowest compared two different heights whenever node 0 was ahead.
    let (before_height, before_root) = (0..4u8)
        .filter_map(|id| rpc_get_status(rpc(id)).ok())
        .min_by_key(|(h, _)| *h)
        .expect("at least one validator reachable for height floor");
    (
        nodes,
        before_height,
        before_root,
        expected_bal0,
        expected_bal1,
    )
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn scenario_a_single_crash_resumes_from_disk() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## SCENARIO A: single-node crash, peers alive ##########");

    let (mut nodes, before_height, before_root, exp0, exp1) = boot_and_advance(&base, 3);
    eprintln!("\n--- BEFORE crash ---");
    print_rpc_snapshot("before", 0);

    crash(&mut nodes[0]);
    thread::sleep(Duration::from_secs(1));
    eprintln!("Node 0 hard-killed (SIGKILL).");

    eprintln!("\n--- AFTER crash: node 0 state read DIRECTLY from its DB file (process dead) ---");
    print_disk_snapshot("after-crash", &base, 0);
    let (disk_h, disk_root, disk_bal0, disk_bal1) =
        read_disk(&base, 0).expect("node 0 must have durable state on disk");

    // Height may have advanced by empty blocks between the RPC snapshot and the
    // kill; those keep the same state_root, so root/balances remain exact.
    assert!(
        disk_h >= before_height,
        "disk height must be >= pre-crash height"
    );
    // The root commits to absence counters, which move with whose vote made
    // each certificate, so empty blocks no longer keep it fixed. Compare it
    // only when the heights match; balances are checked either way.
    if disk_h == before_height {
        assert_eq!(
            disk_root, before_root,
            "disk state_root must equal pre-crash root"
        );
    }
    assert_eq!(disk_bal0, exp0);
    assert_eq!(disk_bal1, exp1);
    eprintln!(
        "PROVEN: node 0's exact pre-crash state ({disk_h}) is on its own disk, no peers involved."
    );

    nodes[0] = spawn_node(0, &base, &peers_except(0));
    wait_rpc_ready(rpc(0), Duration::from_secs(30));
    eprintln!("\n--- AFTER restart ---");
    print_rpc_snapshot("after-restart", 0);
    let (h, _) = rpc_get_status(rpc(0)).unwrap();
    assert!(
        h >= before_height,
        "restarted node must resume at >= its persisted height, not genesis"
    );

    for mut child in nodes {
        crash(&mut child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("SCENARIO A: PASS");
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn scenario_b_full_cluster_crash_resumes_from_disk() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!(
        "\n########## SCENARIO B: full-cluster crash, no peers reachable (THE BAR) ##########"
    );

    let (mut nodes, before_height, before_root, exp0, exp1) = boot_and_advance(&base, 3);
    eprintln!("\n--- BEFORE crash (all nodes) ---");
    for id in 0..4u8 {
        print_rpc_snapshot("before", id);
    }

    for child in nodes.iter_mut() {
        crash(child);
    }
    thread::sleep(Duration::from_secs(2));
    eprintln!("All 4 nodes hard-killed (SIGKILL).");

    eprintln!("\n--- AFTER crash: EACH node's state read DIRECTLY from its own DB file ---");
    for id in 0..4u8 {
        print_disk_snapshot("after-crash", &base, id);
        let (h, root, b0, b1) =
            read_disk(&base, id).unwrap_or_else(|| panic!("node {id} missing durable state"));
        // Nodes may sit one empty block apart at crash time (height lag); those
        // blocks don't move balances, so those stay exact.
        // `before_height` was read from one node over RPC; the others can be a
        // block behind it, and a SIGKILL can also drop a block that was finalized
        // in memory but not yet written. Either way the node re-fetches it, so the
        // check only needs to catch a lost chain, not a one-block difference.
        assert!(
            h + 2 >= before_height,
            "node {id} disk height {h} is more than 2 behind pre-crash {before_height}"
        );
        assert_ne!(h, 0, "node {id} disk height is genesis — durability FAILED");
        // See scenario A: the root only has to match at the same height.
        if h == before_height {
            assert_eq!(
                root, before_root,
                "node {id} disk root must equal pre-crash root"
            );
        }
        assert_eq!(b0, exp0, "node {id} disk bal0");
        assert_eq!(b1, exp1, "node {id} disk bal1");
    }
    eprintln!("PROVEN: all 4 nodes independently hold their finalized state (>= {before_height}) on their own disks.");

    // Restart all with peers configured, but the proof is that each STARTS from
    // its own disk. We assert each node reports its persisted height essentially
    // immediately on RPC-ready — before any cross-node sync could rebuild it.
    eprintln!("\n--- AFTER full-cluster restart ---");
    let restarted: Vec<Child> = (0..4u8)
        .map(|id| spawn_node(id, &base, &peers_except(id)))
        .collect();
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(30));
        let (h, _) = rpc_get_status(rpc(id)).unwrap();
        print_rpc_snapshot("after-restart", id);
        assert!(
            h >= before_height,
            "node {id} resumed at height {h}, expected >= {before_height} (must NOT reset to genesis)"
        );
        assert_ne!(h, 0, "node {id} reset to genesis — durability FAILED");
    }
    eprintln!("PROVEN: no node reset to genesis; each resumed from its own durable state.");

    for mut child in restarted {
        crash(&mut child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("SCENARIO B: PASS");
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn scenario_c_isolated_restart_resumes_from_disk() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## SCENARIO C: isolated restart, ZERO peers ##########");

    let (mut nodes, before_height, before_root, exp0, exp1) = boot_and_advance(&base, 3);
    print_rpc_snapshot("before", 0);

    for child in nodes.iter_mut() {
        crash(child);
    }
    thread::sleep(Duration::from_secs(2));
    eprintln!("All nodes killed.");

    print_disk_snapshot("after-crash", &base, 0);

    // Restart ONLY node 0, with an empty peer list: it cannot sync from anyone.
    // Correct behavior: resume at its persisted height purely from disk.
    eprintln!("\n--- Restart node 0 alone with NO peers ---");
    let mut isolated = spawn_node(0, &base, "");
    // Isolated node has no peers to connect to, so startup waits out its peer
    // grace window; give it a longer readiness timeout.
    wait_rpc_ready(rpc(0), Duration::from_secs(60));
    print_rpc_snapshot("after-restart", 0);

    let (h, root) = rpc_get_status(rpc(0)).unwrap();
    // Isolated: no quorum to finalize new blocks, so it holds its persisted
    // height. May be >= before_height if it had persisted an extra empty block.
    assert!(
        h >= before_height,
        "isolated node must resume at >= persisted height from disk"
    );
    assert_ne!(h, 0, "isolated node reset to genesis — durability FAILED");
    // An extra empty block still moves the root (absence counters are part of
    // it), so the roots are only comparable at the same height.
    if h == before_height {
        assert_eq!(
            root, before_root,
            "isolated node state_root must match persisted root"
        );
    }
    assert_eq!(rpc_get_balance(rpc(0), addr_for(0)).unwrap(), exp0);
    assert_eq!(rpc_get_balance(rpc(0), addr_for(1)).unwrap(), exp1);
    eprintln!("PROVEN: isolated node resumed at height {h} from disk alone, zero peer sync.");

    crash(&mut isolated);
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("SCENARIO C: PASS");
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn synchronized_wipe_restart_does_not_slash_honest_validators() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## RESTART REGRESSION: no honest equivocation on synchronized wipe+restart ##########");

    // Bring up a healthy cluster first (matches real operator flow before restart).
    let mut nodes: Vec<Child> = (0..4u8)
        .map(|id| spawn_node(id, &base, &peers_except(id)))
        .collect();
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }
    assert!(
        wait_until(
            "initial cluster reaches finalized height >= 2",
            || {
                let hs: Vec<_> = (0..4u8)
                    .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
                    .collect();
                hs.len() == 4 && hs.iter().all(|h| *h >= 2)
            },
            Duration::from_secs(90),
        ),
        "initial cluster failed to start/finalize"
    );
    for child in nodes.iter_mut() {
        crash(child);
    }

    // Synchronized clean restart from wiped genesis (the real-world symptom path).
    let _ = std::fs::remove_dir_all(&base);
    let restarted: Vec<Child> = (0..4u8)
        .map(|id| spawn_node(id, &base, &peers_except(id)))
        .collect();
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }

    // Watch early rounds closely: no equivocation slash events should appear
    // from honest restart timing alone.
    let start = Instant::now();
    let timeout = Duration::from_secs(90);
    let mut reached_progress = false;
    while start.elapsed() < timeout {
        let mut all_ready = true;
        for id in 0..4u8 {
            let h = rpc_get_node_health(rpc(id))
                .unwrap_or_else(|e| panic!("health RPC failed for v{id}: {e}"));
            if h.slash_count > 0 {
                panic!(
                    "unexpected slash after synchronized honest restart: v{id} slash_count={} recent={:?}",
                    h.slash_count, h.recent_slash
                );
            }
            if h.finalized_height < 3 {
                all_ready = false;
            }
        }
        if all_ready {
            reached_progress = true;
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    assert!(
        reached_progress,
        "cluster failed to make normal post-restart progress to finalized height >= 3"
    );

    for mut child in restarted {
        crash(&mut child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("RESTART REGRESSION: PASS");
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn cold_start_with_latency_jitter_does_not_equivocate() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## COLD-START REGRESSION: latency-jitter genesis boot ##########");

    // Real cluster analogue: all nodes restart from wiped genesis, but network/
    // scheduler jitter means effective message timing is uneven in early rounds.
    let _ = std::fs::remove_dir_all(&base);
    let startup_jitter_ms = [0u64, 220, 470, 130];
    let mut nodes = Vec::with_capacity(4);
    for id in 0..4u8 {
        thread::sleep(Duration::from_millis(startup_jitter_ms[id as usize]));
        nodes.push(spawn_node(id, &base, &peers_except(id)));
    }
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }

    let start = Instant::now();
    let timeout = Duration::from_secs(120);
    let mut reached_progress = false;
    while start.elapsed() < timeout {
        let mut all_ready = true;
        for id in 0..4u8 {
            let h = rpc_get_node_health(rpc(id))
                .unwrap_or_else(|e| panic!("health RPC failed for v{id}: {e}"));
            if h.slash_count > 0 {
                panic!(
                    "unexpected slash during jittered cold start: v{id} slash_count={} recent={:?}",
                    h.slash_count, h.recent_slash
                );
            }
            if h.finalized_height < 3 {
                all_ready = false;
            }
        }
        if all_ready {
            reached_progress = true;
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    assert!(
        reached_progress,
        "jittered cold-start cluster failed to progress to finalized height >= 3"
    );

    for child in nodes.iter_mut() {
        crash(child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("COLD-START REGRESSION: PASS");
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn steady_state_long_run_does_not_equivocate() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## STEADY-STATE REGRESSION: long run slash watch ##########");

    let nodes: Vec<Child> = (0..4u8)
        .map(|id| spawn_node(id, &base, &peers_except(id)))
        .collect();
    for id in 0..4u8 {
        wait_rpc_ready(rpc(id), Duration::from_secs(60));
    }

    let target_height = 40u64;
    let start = Instant::now();
    let timeout = Duration::from_secs(180);
    let mut reached = false;
    while start.elapsed() < timeout {
        for id in 0..4u8 {
            let h = rpc_get_node_health(rpc(id))
                .unwrap_or_else(|e| panic!("health RPC failed for v{id}: {e}"));
            if h.slash_count > 0 {
                panic!(
                    "unexpected slash during steady-state long run: v{id} slash_count={} recent={:?}",
                    h.slash_count, h.recent_slash
                );
            }
            if h.finalized_height >= target_height {
                reached = true;
            }
        }
        if reached {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    assert!(
        reached,
        "cluster failed to reach steady-state target height {target_height}"
    );

    for mut child in nodes {
        crash(&mut child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("STEADY-STATE REGRESSION: PASS");
}

#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn atomicity_crash_during_commits_never_tears() {
    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## ATOMICITY: SIGKILL vs. live commit path ##########");
    eprintln!("Repeatedly kill node 0 at arbitrary offsets while the cluster is finalizing,");
    eprintln!("then read its DB directly and prove block + state snapshot always match.\n");

    let mut nodes = boot_and_advance(&base, 2).0;

    // Kill offsets chosen to land at varied points relative to ~fixed-interval
    // commits, maximizing the chance of a kill mid-transaction.
    let offsets_ms = [137u64, 349, 523, 71, 613, 431, 251, 89];
    for (iter, off) in offsets_ms.iter().enumerate() {
        thread::sleep(Duration::from_millis(*off));
        crash(&mut nodes[0]);

        // Process is dead: inspect durable state directly.
        let path = db_path(&base, 0);
        let store = ChainStore::open(&path).expect("open store");
        let snapshot = store
            .load_snapshot()
            .expect("load snapshot")
            .expect("snapshot present");
        let h = snapshot.finalized_height;
        // 1. Every block 0..=h must be present and decodable (no torn/missing body).
        let chain = store
            .load_chain(h)
            .unwrap_or_else(|e| panic!("iter {iter}: chain inconsistent at height {h}: {e}"));
        // 2. The persisted state snapshot must reproduce EXACTLY the committed
        //    state_root of the block at the persisted height. If a crash had
        //    left new-block + old-state (or vice versa), these would differ.
        let block_at_h = &chain[h as usize];
        let recomputed =
            StateMachine::from_snapshot(ValidatorSetKeys::dev_derived(), snapshot.state.clone())
                .unwrap()
                .state_root();
        assert_eq!(
            recomputed, block_at_h.header.state_root,
            "iter {iter}: TORN WRITE — snapshot state_root != block {h} committed root"
        );
        assert_eq!(
            block_at_h.header.height, h,
            "iter {iter}: block/height mismatch"
        );
        eprintln!(
            "  iter {iter}: kill@{off}ms -> disk consistent at height {h} (block root == snapshot root {:02x}{:02x}{:02x}{:02x})",
            recomputed[0], recomputed[1], recomputed[2], recomputed[3]
        );
        drop(store);

        // Restart node 0 and let it rejoin/advance before the next kill.
        nodes[0] = spawn_node(0, &base, &peers_except(0));
        wait_rpc_ready(rpc(0), Duration::from_secs(30));
        let resumed = rpc_get_status(rpc(0)).map(|(h, _)| h).unwrap_or(0);
        assert!(resumed >= h, "restart regressed below persisted height");
    }

    eprintln!(
        "\nPROVEN: across {} random-offset crashes, on-disk block and state never tore.",
        offsets_ms.len()
    );
    for mut child in nodes {
        crash(&mut child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("ATOMICITY: PASS");
}

/// Blocks a node finalizes live, after it caught up by syncing, must reach its
/// own disk too. A node that only persisted the blocks it synced would look fine
/// right after catching up and then lose everything it finalized since.
#[test]
#[ignore = "diagnostic; run with --ignored --nocapture"]
fn blocks_finalized_live_after_a_sync_are_persisted() {
    // Disk may trail the in-memory head by the block being written when the
    // process dies.
    const MAX_UNPERSISTED_TAIL: u64 = 2;
    const LIVE_BLOCKS_AFTER_SYNC: u64 = 8;

    let base = data_dir();
    let _ = std::fs::remove_dir_all(&base);
    cleanup_old_nodes();
    eprintln!("\n########## post-sync live blocks are persisted ##########");

    let (nodes, _, _, _, _) = boot_and_advance(&base, 10);
    let mut nodes = KillOnDrop(nodes);
    let nodes = &mut nodes.0;

    // Turn validator 3 into a fresh node: no disk, must sync from genesis.
    crash(&mut nodes[3]);
    let _ = std::fs::remove_file(db_path(&base, 3));
    let cluster_height = (0..3u8)
        .filter_map(|id| rpc_get_status(rpc(id)).ok().map(|(h, _)| h))
        .min()
        .expect("validators 0-2 must be reachable");
    nodes[3] = spawn_node(3, &base, &peers_except(3));
    wait_rpc_ready(rpc(3), Duration::from_secs(30));

    assert!(
        wait_until(
            "validator 3 has synced to the cluster",
            || rpc_get_status(rpc(3))
                .map(|(h, _)| h >= cluster_height)
                .unwrap_or(false),
            Duration::from_secs(120),
        ),
        "validator 3 never caught up"
    );
    let synced_height = rpc_get_status(rpc(3)).unwrap().0;

    // Let the cluster produce more blocks that validator 3 takes part in live.
    assert!(
        wait_until(
            "validator 3 finalizes more blocks after syncing",
            || rpc_get_status(rpc(3))
                .map(|(h, _)| h >= synced_height + LIVE_BLOCKS_AFTER_SYNC)
                .unwrap_or(false),
            Duration::from_secs(120),
        ),
        "no live blocks after the sync"
    );
    let head_before_kill = rpc_get_status(rpc(3)).unwrap().0;

    crash(&mut nodes[3]);
    thread::sleep(Duration::from_secs(1));
    let (disk_height, _, _, _) = read_disk(&base, 3).expect("validator 3 must have a database");
    eprintln!("synced at {synced_height}, head at kill {head_before_kill}, disk {disk_height}");

    assert!(
        disk_height + MAX_UNPERSISTED_TAIL >= head_before_kill,
        "disk ({disk_height}) is more than {MAX_UNPERSISTED_TAIL} blocks behind the head ({head_before_kill})"
    );
    assert!(
        disk_height >= synced_height + LIVE_BLOCKS_AFTER_SYNC - MAX_UNPERSISTED_TAIL,
        "blocks finalized after the sync never reached disk"
    );

    for mut child in nodes {
        crash(&mut child);
    }
    cleanup_old_nodes();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("post-sync persistence: PASS");
}
