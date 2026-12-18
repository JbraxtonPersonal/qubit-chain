//! Smoke test for the always-on `/metrics` + `/healthz` HTTP endpoint: it must
//! bind, serve well-formed responses backed by the SAME snapshot as the RPC,
//! and 404 unknown paths — without any HTTP client dependency.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qubit_consensus::engine::ConsensusEngine;
use qubit_core::VALIDATOR_COUNT;
use qubit_node::observe::http;
use qubit_node::observe::registry::HealthRegistry;

fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    buf
}

fn start_server() -> std::net::SocketAddr {
    let engine = ConsensusEngine::rebuild_from_genesis(0);
    let consensus = Arc::new(Mutex::new(engine));
    let registry = Arc::new(HealthRegistry::new());
    registry.set_peer_counts(3, 3);

    // Bind first (keeping the listener) so the concrete address is known and no
    // rebind race can occur, then hand the bound listener to the server.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    http::serve(listener, consensus, registry);
    addr
}

#[test]
fn metrics_endpoint_serves_prometheus_text() {
    let addr = start_server();
    let resp = http_get(addr, "/metrics");
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "metrics should be 200: {resp:.60}"
    );
    assert!(
        resp.contains("qubit_finalized_height"),
        "missing a core gauge"
    );
    assert!(
        resp.contains("qubit_connected_peers 3"),
        "peer count must come from registry"
    );
    assert!(
        resp.contains("# TYPE"),
        "must be Prometheus exposition format"
    );
    // Validators are listed by key, one line each, whatever the set size.
    assert_eq!(
        resp.matches("qubit_validator_bonded_stake{validator=\"")
            .count(),
        VALIDATOR_COUNT
    );
    assert!(resp.contains("qubit_is_validator 1"));
}

#[test]
fn healthz_endpoint_reports_ok() {
    let addr = start_server();
    let resp = http_get(addr, "/healthz");
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "healthz should be 200: {resp:.60}"
    );
    assert!(
        resp.to_lowercase().contains("ok"),
        "healthz body should say ok"
    );
}

#[test]
fn unknown_path_is_404() {
    let addr = start_server();
    let resp = http_get(addr, "/nope");
    assert!(
        resp.starts_with("HTTP/1.1 404"),
        "unknown path must 404: {resp:.60}"
    );
}
