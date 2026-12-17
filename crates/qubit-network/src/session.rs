//! Wire framing shared by the gossip connection code.
//!
//! The handshake itself lives in [`crate::node_handshake`]. This module holds
//! the byte-level pieces every handshake version needs: the handshake frame
//! reader and writer, the encrypted frame wrapper, and a read helper that does
//! not hang when the peer disconnects.

use std::io::{self, Read, Write};
use std::net::TcpStream;

use qubit_crypto::SessionCipher;

use crate::transport::TransportError;

const WIRE_HANDSHAKE: u8 = 0x00;
const WIRE_ENCRYPTED: u8 = 0x01;

/// Largest handshake frame we will read. The biggest legitimate message is the
/// listener's offer, a little over 6 KB; the cap keeps a hostile length prefix
/// from forcing a large allocation before authentication.
const MAX_HANDSHAKE_FRAME_LEN: usize = 64 * 1024;

/// Wire framing for an encrypted message. Shared by every handshake version so
/// all produce byte-identical frames and a plaintext frame is refused the same way.
pub(crate) fn encrypt_frame_with(
    cipher: &mut SessionCipher,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let body = cipher
        .encrypt(plaintext)
        .map_err(|e| TransportError::Crypto(format!("{e:?}")))?;
    let mut frame = Vec::with_capacity(4 + 1 + body.len());
    let len = (1 + body.len()) as u32;
    frame.extend_from_slice(&len.to_le_bytes());
    frame.push(WIRE_ENCRYPTED);
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub(crate) fn decrypt_payload_with(
    cipher: &mut SessionCipher,
    wire_body: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if wire_body.first() != Some(&WIRE_ENCRYPTED) {
        return Err(TransportError::Handshake(
            "expected encrypted frame, refusing plaintext".into(),
        ));
    }
    cipher
        .decrypt(&wire_body[1..])
        .map_err(|e| TransportError::Crypto(format!("{e:?}")))
}

pub(crate) fn write_handshake_frame(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    let len = (1 + payload.len()) as u32;
    let mut frame = Vec::with_capacity(4 + 1 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.push(WIRE_HANDSHAKE);
    frame.extend_from_slice(payload);
    stream.write_all(&frame)?;
    stream.flush()
}

pub(crate) fn read_handshake_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    read_exact(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if !(2..=MAX_HANDSHAKE_FRAME_LEN).contains(&len) {
        return Err(TransportError::Handshake(
            "handshake frame bad length".into(),
        ));
    }
    let mut body = vec![0u8; len];
    read_exact(stream, &mut body)?;
    if body[0] != WIRE_HANDSHAKE {
        return Err(TransportError::Handshake(
            "expected handshake wire marker".into(),
        ));
    }
    Ok(body[1..].to_vec())
}

pub(crate) fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = stream.read(&mut buf[off..])?;
        // A read of 0 bytes means the peer closed the connection. Without this
        // check the loop spins forever on a dropped handshake, which on an open
        // network lets any peer pin a CPU core by connecting and hanging up.
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-read",
            ));
        }
        off += n;
    }
    Ok(())
}
