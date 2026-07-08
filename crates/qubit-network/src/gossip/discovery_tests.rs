//! Discovery integration tests: transitive peer learning, handshake rejection
//! for mis-announced peers, and connection-limit enforcement.

use std::sync::Arc;
use std::net::{SocketAddr, TcpListener};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use super::GossipNode;
use crate::identity::{GossipIdentity, PeerId, PeerInfo};
use crate::peerbook::DEFAULT_MAX_CONNECTIONS;

use qubit_core::ValidatorSetKeys;

/// Gossip integration tests share localhost TCP; run one at a time.
static GOSSIP_TEST_LOCK: Mutex<()> = Mutex::new(());

fn gossip_test_guard() -> std::sync::MutexGuard<'static, ()> {
    GOSSIP_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn dev_validator_set() -> Arc<ValidatorSetKeys> {
    Arc::new(ValidatorSetKeys::dev_derived())
}

fn ephemeral_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

fn peer(id: u8, addr: SocketAddr) -> PeerInfo {
    PeerInfo::new(PeerId::from_validator(id), addr)
}

fn snapshot(label: &str, nodes: &[(&str, &GossipNode)]) {
    eprintln!("\n--- {label} ---");
    for (name, node) in nodes {
        eprintln!(
            "  {name}: connected={} ids={:?} | known={} ids={:?}",
            node.connected_peer_count(),
            node.connected_peer_ids(),
            node.known_peer_count(),
            node.known_peer_ids(),
        );
    }
}

fn wait_until<F>(desc: &str, timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            eprintln!("OK: {desc}");
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    eprintln!("TIMEOUT: {desc} after {:.0}s", timeout.as_secs_f64());
    false
}

/// A only bootstraps to B; B bootstraps to C and D. A must learn and connect
/// to C and D through B's peer exchange without being told their addresses.
#[test]
fn transitive_discovery_a_learns_c_and_d_via_b() {
    let _guard = gossip_test_guard();

    let addr_a = ephemeral_addr();
    let addr_b = ephemeral_addr();
    let addr_c = ephemeral_addr();
    let addr_d = ephemeral_addr();

    eprintln!(
        "transitive discovery: A(v0)@{addr_a} bootstrap->B(v1)@{addr_b}; \
         B knows C(v2)@{addr_c} D(v3)@{addr_d}"
    );

    // B and C/D start first so B can advertise them once A connects.
    let node_c = GossipNode::bind(
        GossipIdentity::from_validator(2),
        addr_c,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();
    let node_d = GossipNode::bind(
        GossipIdentity::from_validator(3),
        addr_d,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();
    let node_b = GossipNode::bind(
        GossipIdentity::from_validator(1),
        addr_b,
        vec![peer(2, addr_c), peer(3, addr_d)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();

    snapshot(
        "stage-0: B,C,D up; A not started",
        &[
            ("B", &node_b),
            ("C", &node_c),
            ("D", &node_d),
        ],
    );

    let node_a = GossipNode::bind(
        GossipIdentity::from_validator(0),
        addr_a,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();

    snapshot("stage-1: A started (bootstrap B only)", &[("A", &node_a)]);

    assert!(
        wait_until(
            "A connects to bootstrap B",
            Duration::from_secs(15),
            || node_a.connected_peer_ids().contains(&1)
        ),
        "A never connected to B"
    );
    snapshot("stage-2: A connected to B", &[("A", &node_a), ("B", &node_b)]);

    assert!(
        wait_until(
            "A learns C and D in peer book",
            Duration::from_secs(20),
            || {
                let known = node_a.known_peer_ids();
                known.contains(&2) && known.contains(&3)
            }
        ),
        "A peer book missing C or D"
    );
    snapshot(
        "stage-3: A learned C,D in book",
        &[("A", &node_a), ("B", &node_b)],
    );

    assert!(
        wait_until(
            "A connects to C and D via discovery",
            Duration::from_secs(25),
            || {
                let ids = node_a.connected_peer_ids();
                ids.contains(&1) && ids.contains(&2) && ids.contains(&3)
            }
        ),
        "A did not connect to all validators via discovery"
    );
    snapshot(
        "stage-4: A fully connected",
        &[("A", &node_a), ("B", &node_b), ("C", &node_c), ("D", &node_d)],
    );

    assert_eq!(node_a.connected_peer_count(), 3);
    assert_eq!(node_a.known_peer_count(), 3);
}

/// A discovered peer must complete the same ML-KEM handshake. Announcing a
/// mismatched id@addr (wrong id for the listener) is rejected, same as today.
#[test]
fn discovered_peer_bad_handshake_is_rejected() {
    let _guard = gossip_test_guard();

    let addr_a = ephemeral_addr();
    let addr_b = ephemeral_addr();
    let addr_real_c = ephemeral_addr();

    // B is honest; C listens as validator 2.
    let node_c = GossipNode::bind(
        GossipIdentity::from_validator(2),
        addr_real_c,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();
    let node_b = GossipNode::bind(
        GossipIdentity::from_validator(1),
        addr_b,
        vec![peer(2, addr_real_c)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();

    // A bootstraps only to B.
    let node_a = GossipNode::bind(
        GossipIdentity::from_validator(0),
        addr_a,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();

    assert!(
        node_a.wait_for_peers(1, Duration::from_secs(15)),
        "A failed to connect to B"
    );

    // Poison A's book: validator 3 announced at C's listen address (wrong id).
    let poisoned = vec![PeerInfo::new(PeerId::from_validator(3), addr_real_c)];
    node_a.book.lock().unwrap().merge_announce(&poisoned);

    // Wait for a discovery reconnect tick to attempt the bad dial.
    thread::sleep(Duration::from_secs(5));

    let connected = node_a.connected_peer_ids();
    eprintln!(
        "after poisoned announce: A connected ids={connected:?} known={:?}",
        node_a.known_peer_ids()
    );

    assert!(
        !connected.contains(&3),
        "handshake to mis-announced id must not succeed"
    );
    // Honest path still works: B eventually shares the correct id=2 entry.
    assert!(
        wait_until(
            "A connects to real C after honest announce",
            Duration::from_secs(25),
            || node_a.connected_peer_ids().contains(&2)
        ),
        "A should still reach real validator 2 via honest peer exchange"
    );

    let _ = node_b;
    let _ = node_c;
}

/// When more peers are known than max_connections, only the budget is used.
#[test]
fn max_connections_limits_outbound_dials() {
    let _guard = gossip_test_guard();

    let addr_a = ephemeral_addr();
    let addr_b = ephemeral_addr();
    let addr_c = ephemeral_addr();
    let addr_d = ephemeral_addr();

    let max = 1usize;

    let _node_c = GossipNode::bind(
        GossipIdentity::from_validator(2),
        addr_c,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();
    let _node_d = GossipNode::bind(
        GossipIdentity::from_validator(3),
        addr_d,
        vec![peer(1, addr_b)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();
    let _node_b = GossipNode::bind(
        GossipIdentity::from_validator(1),
        addr_b,
        vec![peer(2, addr_c), peer(3, addr_d)],
            DEFAULT_MAX_CONNECTIONS,
            dev_validator_set(),
        )
    .unwrap();

    // A knows B,C,D from bootstrap but may only hold one connection.
    let node_a = GossipNode::bind(
        GossipIdentity::from_validator(0),
        addr_a,
        vec![peer(1, addr_b), peer(2, addr_c), peer(3, addr_d)],
        max,
        dev_validator_set(),
    )
    .unwrap();

    assert!(
        wait_until(
            "A reaches max_connections",
            Duration::from_secs(15),
            || node_a.connected_peer_count() >= max
        ),
        "A never connected"
    );
    thread::sleep(Duration::from_secs(8));

    let connected = node_a.connected_peer_count();
    let ids = node_a.connected_peer_ids();
    eprintln!(
        "max={max}: A connected={connected} ids={ids:?} known={:?}",
        node_a.known_peer_ids()
    );

    assert!(
        connected <= max,
        "connection count {connected} exceeded max {max}"
    );
    assert_eq!(connected, max);
    // Book may know everyone; connections are capped.
    assert!(node_a.known_peer_count() >= 3);
}
