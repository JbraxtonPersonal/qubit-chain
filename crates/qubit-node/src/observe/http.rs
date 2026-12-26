//! HTTP endpoint for scraping node health.
//!
//! Two routes, both always-on:
//! - `GET /metrics`  — Prometheus text exposition of the [`NodeHealth`] snapshot.
//! - `GET /healthz`  — `200 ok` when progressing, `503` when halted (a simple
//!   liveness probe for operators/orchestrators).
//!
//! It shares the SAME snapshot builder as the RPC status call, so scrape and RPC
//! never disagree.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use qubit_consensus::engine::ConsensusEngine;

use super::registry::HealthRegistry;
use super::{metrics, snapshot};
use crate::http::{answer, Response};

/// Scrapes served at once; a monitor needs one or two.
const MAX_CONCURRENT_SCRAPES: usize = 16;

/// Spawn the metrics HTTP server. A bind failure is logged and non-fatal — a
/// node must keep running (and finalizing) even if its observability port is
/// unavailable; it just won't be scrapable until restarted with a free port.
pub fn spawn(
    addr: SocketAddr,
    consensus: Arc<Mutex<ConsensusEngine>>,
    registry: Arc<HealthRegistry>,
) {
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(%addr, error = %e, "metrics endpoint disabled: bind failed");
            return;
        }
    };
    tracing::info!(%addr, "metrics endpoint listening (/metrics, /healthz)");
    serve(listener, consensus, registry);
}

/// Serve on an already-bound listener. Split from [`spawn`] so callers (and
/// tests) that need the concrete bound address can bind first, then serve,
/// avoiding a bind/rebind race on an ephemeral port.
pub fn serve(
    listener: TcpListener,
    consensus: Arc<Mutex<ConsensusEngine>>,
    registry: Arc<HealthRegistry>,
) {
    thread::spawn(move || {
        let limit = crate::limits::ConcurrencyLimit::new(MAX_CONCURRENT_SCRAPES);
        for stream in listener.incoming().flatten() {
            let Some(permit) = limit.try_acquire() else {
                continue;
            };
            let consensus = Arc::clone(&consensus);
            let registry = Arc::clone(&registry);
            thread::spawn(move || {
                let _permit = permit;
                if let Err(e) = handle(stream, &consensus, &registry) {
                    tracing::debug!(error = %e, "metrics client error");
                }
            });
        }
    });
}

fn handle(
    stream: TcpStream,
    consensus: &Mutex<ConsensusEngine>,
    registry: &HealthRegistry,
) -> std::io::Result<()> {
    answer(stream, |path| match path {
        "/metrics" => Response {
            code: 200,
            content_type: "text/plain; version=0.0.4",
            body: metrics::render(&snapshot(consensus, registry)),
        },
        "/healthz" => {
            let health = snapshot(consensus, registry);
            if health.halted {
                text(503, "halted\n")
            } else if health.stalled {
                text(503, "stalled\n")
            } else {
                text(200, &format!("ok {}\n", health.status_label()))
            }
        }
        _ => text(404, "not found"),
    })
}

fn text(code: u16, body: &str) -> Response {
    Response {
        code,
        content_type: "text/plain",
        body: body.into(),
    }
}
