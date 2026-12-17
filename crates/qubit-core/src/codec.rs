use crate::CoreError;

pub trait Encode {
    fn encode(&self, out: &mut Vec<u8>);
}

pub trait Decode: Sized {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError>;
}

/// Length-prefixed byte blob (distinct from `Vec<T>` message lists).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ByteBuf(pub Vec<u8>);

impl Encode for ByteBuf {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.0.len() as u32).encode(out);
        out.extend_from_slice(&self.0);
    }
}

impl Decode for ByteBuf {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (len, mut off) = u32::decode(buf)?;
        let end = off + len as usize;
        let data = buf.get(off..end).ok_or(CoreError::BufferTooShort)?.to_vec();
        off = end;
        Ok((ByteBuf(data), off))
    }
}

impl Encode for u8 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }
}

impl Decode for u8 {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        buf.first()
            .copied()
            .map(|b| (b, 1))
            .ok_or(CoreError::BufferTooShort)
    }
}

impl Encode for u16 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Decode for u16 {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let arr: [u8; 2] = buf
            .get(..2)
            .ok_or(CoreError::BufferTooShort)?
            .try_into()
            .unwrap();
        Ok((u16::from_le_bytes(arr), 2))
    }
}

impl Encode for u32 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Decode for u32 {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let arr: [u8; 4] = buf
            .get(..4)
            .ok_or(CoreError::BufferTooShort)?
            .try_into()
            .unwrap();
        Ok((u32::from_le_bytes(arr), 4))
    }
}

impl Encode for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Encode for u128 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Decode for u128 {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let arr: [u8; 16] = buf
            .get(..16)
            .ok_or(CoreError::BufferTooShort)?
            .try_into()
            .unwrap();
        Ok((u128::from_le_bytes(arr), 16))
    }
}

impl Decode for u64 {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let arr: [u8; 8] = buf
            .get(..8)
            .ok_or(CoreError::BufferTooShort)?
            .try_into()
            .unwrap();
        Ok((u64::from_le_bytes(arr), 8))
    }
}

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> Decode for [u8; N] {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let slice = buf.get(..N).ok_or(CoreError::BufferTooShort)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok((arr, N))
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                v.encode(out);
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let (tag, mut off) = u8::decode(buf)?;
        match tag {
            0 => Ok((None, 1)),
            1 => {
                let (val, n) = T::decode(&buf[off..])?;
                off += n;
                Ok((Some(val), off))
            }
            _ => Err(CoreError::InvalidEncoding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytebuf_roundtrip() {
        let v = ByteBuf(vec![1u8, 2, 3]);
        let mut buf = Vec::new();
        v.encode(&mut buf);
        let (decoded, _) = ByteBuf::decode(&buf).unwrap();
        assert_eq!(decoded, v);
    }
}

/// Largest number of slots reserved up front for a list whose length came off
/// the wire. The length is attacker-controlled, so memory is only committed as
/// items actually decode.
const MAX_PREALLOC: usize = 1024;

/// Reads a list length and refuses one that cannot fit in what is left of the
/// buffer, given each item takes at least one byte. Returns the length and a
/// safe capacity to reserve.
pub fn checked_list_len(len: u32, remaining: usize) -> Result<(usize, usize), CoreError> {
    let len = len as usize;
    if len > remaining {
        return Err(CoreError::InvalidEncoding);
    }
    Ok((len, len.min(MAX_PREALLOC)))
}
