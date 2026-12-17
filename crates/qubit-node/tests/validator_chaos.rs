//! Chaos testing for consensus behavior around slashing and byzantine input.
//!
//! Run explicitly:
//!   cargo test -p qubit-node --release --test validator_chaos -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use qubit_consensus::{sign_vote, validator_keypair, ConsensusMessage, SignedVote, Vote, VoteType};
use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::transaction::{SignedTransaction, Transaction};
use qubit_node::rpc::{
    relay_consensus_to_peers, rpc_get_account, rpc_get_balance, rpc_get_consensus_debug,
    rpc_get_status, rpc_get_validator_bond, rpc_submit_tx,
};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
static CHAOS_TEST_LOCK: Mutex<()> = Mutex::new(());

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

/// Per-process durable-state dir. Wiped at each test boundary so persistence
/// (now on by default) never leaks state between chaos runs — every test starts
/// from a clean genesis, matching pre-persistence behavior.
fn data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("qubit-chaos-{}", std::process::id()))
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
    // Called only at test start/end, so wiping here guarantees a fresh chain.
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

fn submit_transfer(from_seed: u8, to_seed: u8, value: u128, via_rpc: SocketAddr) {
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

fn snapshot_validator_bond(label: &str, validator_id: u8, node_ids: &[u8]) {
    eprintln!("\n--- {label} (validator {validator_id}) ---");
    for nid in node_ids {
        let (bonded, active) = rpc_get_validator_bond(rpc(*nid), validator_id).unwrap();
        let dbg = rpc_get_consensus_debug(rpc(*nid)).unwrap();
        eprintln!(
            "  node v{nid}: bonded={bonded} active={active} fin_h={} live_h={} round={} quorum={} active_count={} floor={} halted={} absent={}",
            dbg.finalized_height,
            dbg.live_height,
            dbg.round,
            dbg.quorum,
            dbg.active_count,
            dbg.min_active_floor,
            dbg.halted_insufficient_validators,
            dbg.absent_count
        );
    }
}

fn snapshot_heights_roots(label: &str, node_ids: &[u8]) -> Vec<(u8, u64, [u8; 32])> {
    eprintln!("\n--- {label} ---");
    let mut out = Vec::new();
    for nid in node_ids {
        let (h, root) = rpc_get_status(rpc(*nid)).unwrap();
        let dbg = rpc_get_consensus_debug(rpc(*nid)).unwrap();
        eprintln!(
            "  v{nid}: finalized={h} root={:02x}{:02x}{:02x}{:02x} live_h={} round={} quorum={} active_count={} floor={} halted={} absent={}",
            root[0],
            root[1],
            root[2],
            root[3],
            dbg.live_height,
            dbg.round,
            dbg.quorum,
            dbg.active_count,
            dbg.min_active_floor,
            dbg.halted_insufficient_validators,
            dbg.absent_count
        );
        out.push((*nid, h, root));
    }
    out
}

fn assert_all_roots_match(label: &str, node_ids: &[u8]) {
    // Nodes finalize at slightly different moments, and a block can change the
    // state root. Comparing roots while one node is a block behind would report a
    // divergence that is only timing, so wait (briefly) for equal heights first.
    let deadline = Instant::now() + Duration::from_secs(20);
    let snap = loop {
        let snap = snapshot_heights_roots(label, node_ids);
        let same_height = snap.windows(2).all(|w| w[0].1 == w[1].1);
        if same_height || Instant::now() >= deadline {
            break snap;
        }
        thread::sleep(Duration::from_millis(500));
    };
    let same_height = snap.windows(2).all(|w| w[0].1 == w[1].1);
    assert!(
        same_height,
        "nodes never reached the same height at {label}: {:?}",
        snap.iter().map(|(id, h, _)| (id, h)).collect::<Vec<_>>()
    );
    assert!(
        snap.windows(2).all(|w| w[0].2 == w[1].2),
        "state roots diverged at {label}: {:?}",
        snap.iter()
            .map(|(id, h, r)| (id, h, &r[..4]))
            .collect::<Vec<_>>()
    );
}

/// Drive an equivocation by delivering the raw conflicting votes to the nodes in
/// `deliver_to` (by validator id) each tick, returning once `target` is slashed
/// inactive on every node in `check_on`.
///
/// The live height/round is re-captured every tick because a node drops any vote
/// whose height does not equal its current height (see `handle_vote`); a
/// one-shot relay of a stale captured height is therefore unreliable. Delivery is
/// restricted to `deliver_to` so callers can control exactly which validators
/// personally observe the raw misbehavior versus learning of it only through
/// finalized-block propagation.
fn drive_equivocation_until_slashed(
    target: u8,
    deliver_to: &[u8],
    check_on: &[u8],
    timeout: Duration,
) {
    let peers: Vec<_> = deliver_to.iter().map(|id| rpc(*id)).collect();
    let start = Instant::now();
    while start.elapsed() < timeout {
        let d = rpc_get_consensus_debug(rpc(0)).unwrap();
        let vote_a = Vote {
            vote_type: VoteType::Prevote,
            height: d.live_height,
            round: d.round,
            block_hash: [1u8; 32],
            validator: target,
        };
        let vote_b = Vote {
            vote_type: VoteType::Prevote,
            height: d.live_height,
            round: d.round,
            block_hash: [2u8; 32],
            validator: target,
        };
        relay_consensus_to_peers(
            &peers,
            &ConsensusMessage::Vote(SignedVote {
                vote: vote_a.clone(),
                signature: sign_vote(
                    &qubit_core::dev_chain_id(),
                    &vote_a,
                    &validator_keypair(target),
                ),
            }),
        );
        relay_consensus_to_peers(
            &peers,
            &ConsensusMessage::Vote(SignedVote {
                vote: vote_b.clone(),
                signature: sign_vote(
                    &qubit_core::dev_chain_id(),
                    &vote_b,
                    &validator_keypair(target),
                ),
            }),
        );

        if check_on.iter().all(|id| {
            let (bonded, active) = rpc_get_validator_bond(rpc(*id), target).unwrap();
            bonded == 0 && !active
        }) {
            assert_all_roots_match("equivocation slash finalized", check_on);
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("timed out driving equivocation for validator {target}");
}

/// Passively wait until `target` is slashed inactive on every node in
/// `node_ids`, WITHOUT delivering any consensus messages. Convergence here can
/// only come from normal block propagation (gossip / RPC sync) carrying the
/// finalized block whose embedded evidence each node re-verifies independently —
/// i.e. it exercises `apply_external_finalized_block` / `catch_up_block` for
/// validators that never personally observed the raw conflicting votes.
fn wait_until_slashed(target: u8, node_ids: &[u8], timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if node_ids
            .iter()
            .all(|id| matches!(rpc_get_validator_bond(rpc(*id), target), Ok((0, false))))
        {
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    snapshot_validator_bond("wait_until_slashed timeout", target, node_ids);
    panic!(
        "validator {target} not slashed on nodes {node_ids:?} via block propagation within timeout"
    );
}

#[test]
#[ignore]
fn chaos_slashed_then_second_outage_halts_cleanly() {
    let _guard = CHAOS_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cleanup_old_nodes();

    let mut nodes: Vec<Child> = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        wait_rpc_ready(rpc(id), Duration::from_secs(30));
    }
    let all = [0u8, 1u8, 2u8, 3u8];

    wait_until(
        "all validators share first finalized height",
        || {
            let hs: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_status(rpc(*id)).ok().map(|(h, _)| h))
                .collect();
            hs.len() == 4 && hs[0] > 0 && hs.iter().all(|h| *h == hs[0])
        },
        Duration::from_secs(60),
    );

    assert_all_roots_match("after first finalized height", &all);

    // Step 1: slash validator 2 by equivocation.
    let target = 2u8;
    snapshot_validator_bond("before equivocation", target, &all);
    drive_equivocation_until_slashed(target, &all, &all, Duration::from_secs(90));
    eprintln!("OK: validator 2 is slashed inactive on all nodes");
    snapshot_validator_bond("after equivocation", target, &all);
    assert_all_roots_match("after equivocation slash", &all);

    // Confirm quorum recomputed with one inactive validator.
    let quorum_after_slash: Vec<u8> = all
        .iter()
        .map(|id| rpc_get_consensus_debug(rpc(*id)).unwrap().quorum)
        .collect();
    eprintln!("quorum after slashing: {quorum_after_slash:?}");

    // Step 2: clean outage of validator 3.
    stop_child(nodes.remove(3));
    thread::sleep(Duration::from_secs(2));
    eprintln!("killed validator 3 (clean outage)");

    // Push a tx after outage to exercise forward progress / halt behavior.
    submit_transfer(0, 1, 7, rpc(0));

    let survivors = [0u8, 1u8];
    let before = snapshot_heights_roots("before halt window (survivors)", &survivors);
    thread::sleep(Duration::from_secs(20));
    let after = snapshot_heights_roots("after halt window (survivors)", &survivors);
    assert_all_roots_match("halt window end", &survivors);

    let same_heights = before
        .iter()
        .zip(after.iter())
        .all(|((id_a, h0, _), (id_b, h1, _))| id_a == id_b && h0 == h1);
    let same_roots = after.windows(2).all(|w| w[0].2 == w[1].2);
    eprintln!(
        "halt diagnostics: same_heights={} same_roots={} heights_before={:?} heights_after={:?}",
        same_heights,
        same_roots,
        before.iter().map(|x| x.1).collect::<Vec<_>>(),
        after.iter().map(|x| x.1).collect::<Vec<_>>()
    );

    // Desired behavior for this chaos scenario: halt cleanly (no new finalized blocks),
    // no divergence across survivors.
    assert!(
        same_heights,
        "expected clean halt, but finalized heights advanced"
    );
    assert!(same_roots, "state roots diverged between surviving nodes");

    for child in nodes {
        stop_child(child);
    }
    cleanup_old_nodes();
}

#[test]
#[ignore]
fn chaos_byzantine_votes_are_rejected_without_liveness_loss() {
    let _guard = CHAOS_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cleanup_old_nodes();

    let mut nodes: Vec<Child> = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        wait_rpc_ready(rpc(id), Duration::from_secs(30));
    }
    let all = [0u8, 1u8, 2u8, 3u8];

    wait_until(
        "all validators share first finalized height",
        || {
            let hs: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_status(rpc(*id)).ok().map(|(h, _)| h))
                .collect();
            hs.len() == 4 && hs[0] > 0 && hs.iter().all(|h| *h == hs[0])
        },
        Duration::from_secs(60),
    );

    let pre = snapshot_heights_roots("before byzantine injection", &all);
    assert_all_roots_match("before byzantine injection", &all);

    let d = rpc_get_consensus_debug(rpc(0)).unwrap();
    let h = d.live_height;
    let r = d.round;
    eprintln!("injecting byzantine votes at height={h} round={r}");

    // Byzantine case A: bad signature (claims validator 3, signed by validator 0 key).
    let bad_sig_vote = Vote {
        vote_type: VoteType::Prevote,
        height: h,
        round: r,
        block_hash: [9u8; 32],
        validator: 3,
    };
    let forged_sig = sign_vote(
        &qubit_core::dev_chain_id(),
        &bad_sig_vote,
        &validator_keypair(0),
    );
    relay_consensus_to_peers(
        &[rpc(0), rpc(1), rpc(2), rpc(3)],
        &ConsensusMessage::Vote(SignedVote {
            vote: bad_sig_vote,
            signature: forged_sig,
        }),
    );

    // Byzantine case B: valid signature, but vote for a nonsense block hash.
    let nonsense_vote = Vote {
        vote_type: VoteType::Precommit,
        height: h,
        round: r,
        block_hash: [0xAAu8; 32],
        validator: 2,
    };
    relay_consensus_to_peers(
        &[rpc(0), rpc(1), rpc(2), rpc(3)],
        &ConsensusMessage::Vote(SignedVote {
            vote: nonsense_vote.clone(),
            signature: sign_vote(
                &qubit_core::dev_chain_id(),
                &nonsense_vote,
                &validator_keypair(2),
            ),
        }),
    );

    // Healthy network should keep finalizing despite byzantine injections.
    wait_until(
        "network continues finalizing after byzantine vote injection",
        || {
            let hs: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_status(rpc(*id)).ok().map(|(h2, _)| h2))
                .collect();
            hs.len() == 4 && hs.iter().all(|h2| *h2 >= pre[0].1 + 2)
        },
        Duration::from_secs(90),
    );

    let _post = snapshot_heights_roots("after byzantine injection", &all);
    assert_all_roots_match("after byzantine injection", &all);

    // Extra liveness evidence: submit tx and verify all apply it.
    submit_transfer(0, 1, 11, rpc(0));
    let recipient = Address::from_public_key(&dev_keypair(1).public.0);
    wait_until(
        "all validators apply post-byzantine transfer",
        || {
            let bals: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_balance(rpc(*id), recipient).ok())
                .collect();
            bals.len() == 4 && bals.iter().all(|b| *b == bals[0])
        },
        Duration::from_secs(90),
    );
    assert_all_roots_match("after post-byzantine transfer", &all);

    for child in nodes {
        stop_child(child);
    }
    cleanup_old_nodes();
}

#[test]
#[ignore]
fn chaos_halt_clears_and_resumes_after_validator_returns() {
    let _guard = CHAOS_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cleanup_old_nodes();

    let mut nodes: Vec<Child> = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        wait_rpc_ready(rpc(id), Duration::from_secs(30));
    }
    let all = [0u8, 1u8, 2u8, 3u8];

    wait_until(
        "all validators share first finalized height",
        || {
            let hs: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_status(rpc(*id)).ok().map(|(h, _)| h))
                .collect();
            hs.len() == 4 && hs[0] > 0 && hs.iter().all(|h| *h == hs[0])
        },
        Duration::from_secs(60),
    );

    // Slash validator 2 inactive first.
    drive_equivocation_until_slashed(2, &all, &all, Duration::from_secs(90));
    eprintln!("OK: validator 2 slashed inactive");
    snapshot_validator_bond("after slash before outage", 2, &all);
    assert_all_roots_match("after slash before outage", &all);

    // Kill validator 3 -> should halt due floor breach.
    stop_child(nodes.remove(3));
    thread::sleep(Duration::from_secs(2));
    eprintln!("killed validator 3");

    wait_until(
        "survivors report explicit halted state",
        || {
            [0u8, 1u8].iter().all(|id| {
                let dbg = rpc_get_consensus_debug(rpc(*id)).unwrap();
                dbg.halted_insufficient_validators && dbg.active_count < dbg.min_active_floor
            })
        },
        Duration::from_secs(60),
    );
    let halted_before = snapshot_heights_roots("during halt window", &[0u8, 1u8]);
    thread::sleep(Duration::from_secs(10));
    let halted_after = snapshot_heights_roots("during halt window +10s", &[0u8, 1u8]);
    assert_all_roots_match("during halt window", &[0u8, 1u8]);
    assert!(
        halted_before
            .iter()
            .zip(halted_after.iter())
            .all(|(a, b)| a.1 == b.1),
        "finalized height must remain stable while halted"
    );

    // Restart validator 3 -> halt should clear and finalization should resume.
    nodes.push(spawn_node(3));
    wait_rpc_ready(rpc(3), Duration::from_secs(30));
    eprintln!("restarted validator 3");

    wait_until(
        "halt state clears once floor restored",
        || {
            [0u8, 1u8, 3u8].iter().all(|id| {
                let dbg = rpc_get_consensus_debug(rpc(*id)).unwrap();
                !dbg.halted_insufficient_validators && dbg.active_count >= dbg.min_active_floor
            })
        },
        Duration::from_secs(90),
    );

    let resumed_start = rpc_get_status(rpc(0)).unwrap().0;
    wait_until(
        "all resumed nodes finalize and converge roots",
        || {
            let s0 = rpc_get_status(rpc(0)).ok();
            let s1 = rpc_get_status(rpc(1)).ok();
            let s3 = rpc_get_status(rpc(3)).ok();
            match (s0, s1, s3) {
                (Some((h0, r0)), Some((h1, r1)), Some((h3, r3))) => {
                    h0 >= resumed_start + 1
                        && h1 >= resumed_start + 1
                        && h3 >= resumed_start + 1
                        && r0 == r1
                        && r1 == r3
                }
                _ => false,
            }
        },
        Duration::from_secs(120),
    );
    snapshot_heights_roots("after halt clears and resumes", &[0u8, 1u8, 3u8]);
    assert_all_roots_match("after halt clears and resumes", &[0u8, 1u8, 3u8]);

    for child in nodes {
        stop_child(child);
    }
    cleanup_old_nodes();
}

#[test]
#[ignore]
fn chaos_staggered_equivocation_converges_roots() {
    let _guard = CHAOS_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cleanup_old_nodes();

    let mut nodes: Vec<Child> = Vec::new();
    for id in 0..4u8 {
        nodes.push(spawn_node(id));
        wait_rpc_ready(rpc(id), Duration::from_secs(30));
    }
    let all = [0u8, 1u8, 2u8, 3u8];

    wait_until(
        "all validators share first finalized height",
        || {
            let hs: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_status(rpc(*id)).ok().map(|(h, _)| h))
                .collect();
            hs.len() == 4 && hs[0] > 0 && hs.iter().all(|h| *h == hs[0])
        },
        Duration::from_secs(60),
    );
    assert_all_roots_match("staggered test baseline", &all);

    let target = 2u8;

    // Phase 1: deliver the raw conflicting votes ONLY to validators 0 and 1, and
    // drive until BOTH have finalized the equivocation slash. Delivery is
    // restricted to {0, 1}, so validators 2 and 3 never personally observe the
    // raw misbehavior — their only possible source of truth is the finalized
    // block(s) that 0/1 produce, which carry self-contained embedded evidence.
    eprintln!("phase 1: drive equivocation to validators 0,1 ONLY");
    drive_equivocation_until_slashed(target, &[0, 1], &[0, 1], Duration::from_secs(120));
    eprintln!("OK: validators 0,1 finalized the equivocation slash");
    snapshot_validator_bond("after phase 1 (0,1 slashed)", target, &all);

    // Phase 2: do NOT re-deliver any raw votes. Validators 2 and 3 must converge
    // purely by receiving and independently re-verifying 0/1's already-finalized
    // block through normal propagation (gossip / RPC sync ->
    // apply_external_finalized_block / catch_up_block), which re-runs evidence and
    // commit-certificate verification. If convergence secretly depended on 2/3
    // seeing the raw conflicting votes, this wait would time out instead.
    eprintln!("phase 2: nodes 2,3 catch up via block propagation only (no raw votes)");
    wait_until_slashed(target, &[2, 3], Duration::from_secs(120));
    eprintln!("OK: validators 2,3 slashed via finalized-block propagation");

    // Final convergence: require ALL FOUR nodes to reach the same finalized
    // height first (tolerating transient height lag), then assert identical state
    // roots across every node — not a subset.
    wait_until(
        "all four nodes converge to a common finalized height",
        || {
            let hs: Vec<_> = all
                .iter()
                .filter_map(|id| rpc_get_status(rpc(*id)).ok().map(|(h, _)| h))
                .collect();
            hs.len() == 4 && hs.iter().all(|h| *h == hs[0])
        },
        Duration::from_secs(60),
    );
    assert_all_roots_match("after staggered equivocation slash", &all);

    for child in nodes {
        stop_child(child);
    }
    cleanup_old_nodes();
}
