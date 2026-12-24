//! No node is special: old blocks are deleted everywhere, a newcomer still
//! gets in, and it can in turn bring in the next one after the nodes it learned
//! from are gone. Real processes.
//! Run: cargo test -p qubit-node --release --test checkpoint_sync -- --ignored --nocapture

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use qubit_network::PeerId;
use qubit_node::rpc::{rpc_get_block, rpc_get_history, rpc_get_status};

const PORT_BASE: u16 = 27400;
const STATE_EVERY: u64 = 20;
const KEEP_BLOCKS: u64 = 80;

fn gossip(id: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), PORT_BASE + id as u16)
}

fn rpc(id: u8) -> SocketAddr {
    SocketAddr::new(gossip(id).ip(), gossip(id).port() + 100)
}

fn data_dir() -> PathBuf {
    std::env::temp_dir().join(format!("qubit-checkpoint-sync-{}", std::process::id()))
}

/// Stops every node when the test ends, however it ends.
struct Nodes(Vec<(u8, Child)>);

impl Nodes {
    fn start(&mut self, id: u8, seeds: &[u8], extra: &[&str]) {
        let seeds: Vec<String> = seeds
            .iter()
            .map(|&s| format!("{}@{}", PeerId::from_validator(s), gossip(s)))
            .collect();
        let dir = data_dir().join(id.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_qubit-node"))
            .args(["--id", &id.to_string(), "--dev-keys"])
            .args(["--listen", &gossip(id).to_string()])
            .args(["--rpc", &rpc(id).to_string()])
            .args(["--bootstrap-peers", &seeds.join(",")])
            .args(["--data-dir", dir.to_str().unwrap()])
            .args(["--staking-from", "1", "--epoch-blocks", "5"])
            .args(["--state-every", &STATE_EVERY.to_string()])
            .args(["--keep-blocks", &KEEP_BLOCKS.to_string()])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.0.push((id, child));
    }

    fn stop(&mut self, id: u8) {
        for (_, child) in self.0.iter_mut().filter(|(i, _)| *i == id) {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.0.retain(|(i, _)| *i != id);
    }
}

impl Drop for Nodes {
    fn drop(&mut self) {
        for (_, child) in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
        if !thread::panicking() {
            let _ = std::fs::remove_dir_all(data_dir());
        }
    }
}

fn height(id: u8) -> u64 {
    rpc_get_status(rpc(id)).map(|(h, _)| h).unwrap_or(0)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        let waited = start.elapsed();
        assert!(waited < Duration::from_secs(120), "timed out: {what}");
        thread::sleep(Duration::from_millis(200));
    }
}

fn assert_same_chain(a: u8, b: u8) {
    let height = height(a).min(height(b));
    let block = |id| rpc_get_block(rpc(id), height).unwrap().unwrap();
    assert_eq!(block(a).hash(), block(b).hash());
}

#[test]
#[ignore]
fn newcomers_join_from_any_node_after_the_first_blocks_are_gone() {
    let mut nodes = Nodes(Vec::new());
    for id in 0..4u8 {
        let others: Vec<u8> = (0..4).filter(|o| *o != id).collect();
        nodes.start(id, &others, &[]);
    }
    let gone = |id: u8| rpc_get_history(rpc(id)).is_ok_and(|h| h.oldest_block > STATE_EVERY);
    wait_until("every node to delete its first blocks", || (0..4).all(gone));

    // One listed peer has nobody to be compared with, so it is not believed.
    nodes.start(6, &[0], &["--join"]);

    nodes.start(4, &[0, 1], &["--join"]);
    wait_until("the first newcomer to catch up", || {
        height(4) > 0 && height(4) + 2 >= height(0)
    });
    assert_same_chain(0, 4);
    let start = rpc_get_history(rpc(4)).unwrap().oldest_block;
    assert!(start > 1 && start % STATE_EVERY == 0, "began at {start}");
    assert_eq!(height(6), 0, "a single peer must not be enough");
    nodes.stop(6);

    // The newcomer has to be able to stand in for the nodes it learned from.
    wait_until("the newcomer to take state copies of its own", || {
        rpc_get_history(rpc(4)).is_ok_and(|h| h.states.len() == 3)
    });
    nodes.stop(0);
    nodes.start(5, &[0, 1, 4], &["--join"]);
    wait_until("the second newcomer to catch up", || {
        height(5) > 0 && height(5) + 2 >= height(1)
    });
    assert_same_chain(1, 5);

    wait_until("node 5 to remember nodes it was not given", || {
        nodes_known_to(5).iter().any(|id| [2, 3].contains(id))
    });

    // Every address node 5 was given is gone or going: it carries on through
    // nodes it was never told about.
    nodes.stop(5);
    nodes.stop(4);
    nodes.start(4, &[1, 2, 3], &["--join"]);
    nodes.start(5, &[0], &["--join"]);
    let before = height(1);
    wait_until("node 5 to return without its seeds", || {
        height(5) > before + 5
    });
    assert_same_chain(1, 5);
}

/// The peers saved by node `id`, as test ids.
fn nodes_known_to(id: u8) -> Vec<u8> {
    let saved = std::fs::read_to_string(data_dir().join(id.to_string()).join("peers"));
    let saved = saved.unwrap_or_default();
    (0..7)
        .filter(|&n| saved.contains(&gossip(n).to_string()))
        .collect()
}
