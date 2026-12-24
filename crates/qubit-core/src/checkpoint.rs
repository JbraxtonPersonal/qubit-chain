//! Starting from a recent state instead of from the first block.
//!
//! A checkpoint names one finalized block. Whoever holds that name can check a
//! copy of the chain's state from any peer, trusted or not: the block commits
//! to the state through `state_root`, and the state has to hash to exactly
//! that. What the copy cannot prove is that the block belongs to the real
//! chain, so where the checkpoint itself comes from is the one thing to get
//! right (see the node's sync module).

use std::fmt;
use std::str::FromStr;

use crate::validator_set::{hex_decode, hex_encode};

/// A finalized block, by height and hash. Written `height:hash`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub block_hash: [u8; 32],
}

impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.height, hex_encode(&self.block_hash))
    }
}

impl FromStr for Checkpoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (height, hash) = s
            .trim()
            .split_once(':')
            .ok_or("a checkpoint is written height:hash")?;
        // The decoder slices by byte, which only works on ASCII.
        if !hash.is_ascii() {
            return Err("checkpoint hash must be 64 hex characters".into());
        }
        Ok(Self {
            height: height
                .parse()
                .map_err(|_| "checkpoint height is not a number")?,
            block_hash: hex_decode(hash)?
                .try_into()
                .map_err(|_| "checkpoint hash must be 64 hex characters")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_back_what_it_prints_and_refuses_anything_else() {
        let checkpoint = Checkpoint {
            height: 25_000,
            block_hash: [0xAB; 32],
        };
        assert_eq!(checkpoint.to_string().parse(), Ok(checkpoint));
        for bad in ["", "25000", "x:ab", "25000:abcd", "25000:zz", "25000:é1"] {
            assert!(bad.parse::<Checkpoint>().is_err(), "{bad}");
        }
    }
}
