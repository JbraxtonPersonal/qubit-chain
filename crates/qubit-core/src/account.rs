use std::fmt;

use qubit_crypto::{hash256, DSA_PUBKEY_LEN};

pub const ADDRESS_LEN: usize = 32;

/// A quantity of the native coin, in its smallest unit. 128 bits so that a
/// supply of a billion coins with 18 decimals still fits with room to spare;
/// all arithmetic on it is checked.
pub type Amount = u128;

/// Account address derived from the owner's ML-DSA public key (SHA3-256).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct Address(pub [u8; ADDRESS_LEN]);

impl Address {
    pub fn from_public_key(pubkey: &[u8; DSA_PUBKEY_LEN]) -> Self {
        Self(hash256(pubkey))
    }

    pub fn as_bytes(&self) -> &[u8; ADDRESS_LEN] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::HexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != ADDRESS_LEN {
            return Err(hex::HexError::InvalidStringLength);
        }
        let mut arr = [0u8; ADDRESS_LEN];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", hex::encode(&self.0[..4]))
    }
}

/// On-chain account state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: Amount,
    pub nonce: u64,
}

impl Account {
    pub fn new(balance: Amount) -> Self {
        Self { balance, nonce: 0 }
    }
}

/// Backward-compatible alias.
pub type AccountId = Address;

mod hex {
    use std::fmt;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HexError {
        InvalidChar,
        InvalidStringLength,
    }

    impl fmt::Display for HexError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                HexError::InvalidChar => write!(f, "invalid hex character"),
                HexError::InvalidStringLength => write!(f, "invalid hex string length"),
            }
        }
    }

    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, HexError> {
        if s.len() % 2 != 0 {
            return Err(HexError::InvalidStringLength);
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let chars: Vec<char> = s.chars().collect();
        for chunk in chars.chunks(2) {
            let hi = from_hex_digit(chunk[0])?;
            let lo = from_hex_digit(chunk[1])?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn from_hex_digit(c: char) -> Result<u8, HexError> {
        match c {
            '0'..='9' => Ok(c as u8 - b'0'),
            'a'..='f' => Ok(c as u8 - b'a' + 10),
            'A'..='F' => Ok(c as u8 - b'A' + 10),
            _ => Err(HexError::InvalidChar),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_hex_roundtrip() {
        let addr = Address([42u8; ADDRESS_LEN]);
        let hex = addr.to_hex();
        assert_eq!(Address::from_hex(&hex).unwrap(), addr);
    }
}
