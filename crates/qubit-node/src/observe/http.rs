//! Minimal, dependency-free HTTP/1.1 endpoint for scraping node health.
//!
//! Two routes, both always-on:
//! - `GET /metrics`  — Prometheus text exposition of the [`NodeHealth`] snapshot.
//! - `GET /healthz`  — `200 ok` when progressing, `503` when halted (a simple
//!   liveness probe for operators/orchestrators).
//!
//! A hand-rolled responder is deliberate: pulling hyper/axum + a metrics
//! exporter would add a large async stack to a pre-testnet node for what is a
//! few lines of blocking I/O. It reads only the request line, ignores the body
//! (all routes are GET), and applies read/write timeouts so a slow or hostile
//! client cannot tie up a handler thread. It shares the SAME snapshot builder as
//! the RPC status call, so scrape and RPC never disagree.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use qubit_consensus::engine::ConsensusEngine;

use super::registry::HealthRegistry;
use super::{metrics, snapshot};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Scrapes served at once; a monitor needs one or two.
const MAX_CONCURRENT_SCRAPES: usize = 16;
/// The request line alone is read; cap it so a client cannot stream forever.
const MAX_REQUEST_LINE: usize = 8 * 1024;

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
    mut stream: TcpStream,
    consensus: &Mutex<ConsensusEngine>,
    registry: &HealthRegistry,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let path = match read_request_target(&mut stream)? {
        Some(p) => p,
        None => return write_response(&mut stream, 400, "text/plain", b"bad request"),
    };

    match path.as_str() {
        "/metrics" => {
            let body = metrics::render(&snapshot(consensus, registry));
            write_response(
                &mut stream,
                200,
                "text/plain; version=0.0.4",
                body.as_bytes(),
            )
        }
        "/healthz" => {
            let health = snapshot(consensus, registry);
            let (code, body) = if health.halted {
                (503, "halted\n".to_string())
            } else if health.stalled {
                (503, "stalled\n".to_string())
            } else {
                (200, format!("ok {}\n", health.status_label()))
            };
            write_response(&mut stream, code, "text/plain", body.as_bytes())
        }
        _ => write_response(&mut stream, 404, "text/plain", b"not found"),
    }
}

/// Read the request line and return its target path (e.g. `/metrics`). The full
/// header block (up to the blank line) is drained so no unread bytes remain in
/// the socket — on Windows, closing with unread data triggers a TCP RST that
/// surfaces to the client as a connection reset instead of a clean EOF.
fn read_request_target(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    let mut first_line: Option<String> = None;
    let mut line = Vec::with_capacity(128);
    let mut total = 0usize;
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break; // client closed
        }
        total += 1;
        if total > MAX_REQUEST_LINE {
            return Ok(None);
        }
        match byte[0] {
            b'\n' => {
                if first_line.is_none() {
                    first_line = Some(String::from_utf8_lossy(&line).into_owned());
                }
                // A blank line (only the stripped \r was present) ends the headers.
                if line.is_empty() {
                    break;
                }
                line.clear();
            }
            b'\r' => {}
            b => line.push(b),
        }
    }

    // Expected request line: "GET /path HTTP/1.1"
    let line = first_line.unwrap_or_default();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" || target.is_empty() {
        return Ok(None);
    }
    Ok(Some(target.to_string()))
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}
