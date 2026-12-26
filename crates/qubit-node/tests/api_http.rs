//! The JSON API over a real socket: shapes a reader depends on, and what bad
//! requests get back.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use qubit_consensus::engine::ConsensusEngine;
use qubit_core::{dev_genesis, dev_keypair, Address, ChainSnapshot, ValidatorSetKeys};
use qubit_node::api;
use qubit_storage::ChainStore;

/// A node at genesis. The directory lives as long as the test holds it.
fn start(name: &str) -> (SocketAddr, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("qubit-api-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = ChainStore::open(dir.join("chain.redb")).unwrap();
    let (state, genesis) = dev_genesis();
    let snapshot = ChainSnapshot::new(
        0,
        genesis.hash(),
        state.export_snapshot(),
        Vec::new(),
        Vec::new(),
    );
    store
        .commit_genesis(&genesis, &snapshot, &ValidatorSetKeys::dev_derived())
        .unwrap();
    let engine = ConsensusEngine::rebuild_from_genesis(0);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    api::serve(listener, Arc::new(Mutex::new(engine)), Arc::new(store));
    (addr, dir)
}

fn request(addr: SocketAddr, line: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(stream, "{line} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let code = head.split(' ').nth(1).unwrap().parse().unwrap();
    (code, body.to_string())
}

#[test]
fn it_answers_with_the_documented_fields() {
    let (addr, dir) = start("fields");
    let (code, status) = request(addr, "GET /v1/status");
    assert_eq!(code, 200);
    for field in ["\"chain_id\":\"", "\"height\":0", "\"oldest_block\":0"] {
        assert!(status.contains(field), "{field} missing from {status}");
    }

    let (code, block) = request(addr, "GET /v1/blocks/0");
    assert_eq!(code, 200);
    assert!(block.contains("\"proposer\":null,"), "{block}");
    let (_, page) = request(addr, "GET /v1/blocks?limit=5&before=1");
    assert_eq!(page, format!("{{\"blocks\":[{block}]}}"));

    // Balances are text: they can be larger than a JavaScript number holds.
    let rich = Address::from_public_key(&dev_keypair(1).public.0).to_hex();
    let (_, account) = request(addr, &format!("GET /v1/accounts/{rich}"));
    assert!(account.contains("\"balance\":\"1"), "{account}");
    let empty = "ab".repeat(32);
    let (code, account) = request(addr, &format!("GET /v1/accounts/{empty}"));
    assert_eq!(code, 200);
    assert!(account.contains("\"balance\":\"0\""), "{account}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn bad_requests_get_an_error_and_nothing_else() {
    let (addr, dir) = start("errors");
    for (line, expected) in [
        ("GET /v1/blocks/7", 404),
        ("GET /v1/nothing", 404),
        ("GET /", 404),
        ("GET /v1/blocks/-1", 400),
        ("GET /v1/blocks?limit=lots", 400),
        ("GET /v1/blocks?page=2", 400),
        ("GET /v1/accounts/nope", 400),
        ("GET /v1/accounts/\u{e9}", 400),
        ("POST /v1/status", 400),
    ] {
        assert_eq!(request(addr, line).0, expected, "{line}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
