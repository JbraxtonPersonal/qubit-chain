//! The few lines of HTTP/1.1 the node's read-only endpoints share.
//!
//! Hand-rolled on purpose: a web framework would add a large async stack for
//! what is one request line in and one response out. Only GET is understood
//! and any body is ignored.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Set on both directions, so a silent client cannot hold a thread for long.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on the request line and headers, so a client cannot stream forever.
const MAX_REQUEST_HEAD: usize = 8 * 1024;

pub struct Response {
    pub code: u16,
    pub content_type: &'static str,
    pub body: String,
}

/// Read one request from `stream` and answer it with what `route` returns for
/// its target (e.g. `/metrics`).
pub fn answer(mut stream: TcpStream, route: impl FnOnce(&str) -> Response) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let response = match read_target(&mut stream)? {
        Some(target) => route(&target),
        None => Response {
            code: 400,
            content_type: "text/plain",
            body: "bad request".into(),
        },
    };
    write_response(&mut stream, &response)
}

/// Read the request line and return its target path (e.g. `/metrics`). The full
/// header block (up to the blank line) is drained so no unread bytes remain in
/// the socket — on Windows, closing with unread data triggers a TCP RST that
/// surfaces to the client as a connection reset instead of a clean EOF.
fn read_target(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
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
        if total > MAX_REQUEST_HEAD {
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

fn write_response(stream: &mut TcpStream, response: &Response) -> std::io::Result<()> {
    let reason = match response.code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    };
    // Everything served is public and read-only, so any web page may read it.
    let header = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        response.code,
        response.content_type,
        response.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(response.body.as_bytes())?;
    stream.flush()
}
