//! Pluggable upper-layer `Lane C` sub-protocol extension registry & TLV codec (`vlink_ext`).

use std::ops::RangeInclusive;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtError {
    InvalidName,
    ReservedType(u8),
    InvalidCapBit,
    DuplicateName,
    CapCollision,
    OverlappingRange,
}

/// Core transport reserved message types (`0x31`, `0x32`, `0x42`, `0x43`, `0x50..=0x56`).
pub const fn is_reserved_type(msg_type: u8) -> bool {
    matches!(msg_type, 0x31 | 0x32 | 0x42 | 0x43 | 0x50..=0x56)
}

type ExtHandler = Box<dyn Fn(u8, &[u8]) -> i32 + Send + Sync>;

struct ExtEntry {
    name: String,
    cap_bit: u32,
    range: RangeInclusive<u8>,
    handler: ExtHandler,
}

impl std::fmt::Debug for ExtEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtEntry")
            .field("name", &self.name)
            .field("cap_bit", &self.cap_bit)
            .field("range", &self.range)
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct ExtRegistry {
    entries: Vec<ExtEntry>,
    local_mask: u32,
}

impl ExtRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn local_mask(&self) -> u32 {
        self.local_mask
    }

    pub fn negotiate(&self, peer_mask: u32) -> u32 {
        self.local_mask & peer_mask
    }

    pub fn register<F>(
        &mut self,
        name: &str,
        cap_bit: u32,
        range: RangeInclusive<u8>,
        handler: F,
    ) -> Result<(), ExtError>
    where
        F: Fn(u8, &[u8]) -> i32 + Send + Sync + 'static,
    {
        if name.is_empty()
            || name.len() >= 32
            || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ExtError::InvalidName);
        }
        if cap_bit != 0 && !cap_bit.is_power_of_two() {
            return Err(ExtError::InvalidCapBit);
        }
        for t in range.clone() {
            if is_reserved_type(t) {
                return Err(ExtError::ReservedType(t));
            }
        }
        for e in &self.entries {
            if e.name == name {
                return Err(ExtError::DuplicateName);
            }
            if cap_bit != 0 && e.cap_bit == cap_bit {
                return Err(ExtError::CapCollision);
            }
            if range.start() <= e.range.end() && e.range.start() <= range.end() {
                return Err(ExtError::OverlappingRange);
            }
        }
        self.local_mask |= cap_bit;
        self.entries.push(ExtEntry { name: name.to_string(), cap_bit, range, handler: Box::new(handler) });
        Ok(())
    }

    pub fn dispatch(&self, active_mask: u32, msg_type: u8, payload: &[u8]) -> Option<i32> {
        if is_reserved_type(msg_type) {
            return None;
        }
        let e = self.entries.iter().find(|e| e.range.contains(&msg_type))?;
        if e.cap_bit != 0 && (active_mask & e.cap_bit) == 0 {
            return None;
        }
        Some((e.handler)(msg_type, payload))
    }
}

pub fn encode_tlv(items: &[(u16, &[u8])]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for &(tag, val) in items {
        let len = u16::try_from(val.len()).ok()?;
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(val);
    }
    Some(out)
}

pub fn decode_tlv(mut bytes: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return None;
        }
        let tag = u16::from_be_bytes([bytes[0], bytes[1]]);
        let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        bytes = &bytes[4..];
        if bytes.len() < len {
            return None;
        }
        out.push((tag, &bytes[..len]));
        bytes = &bytes[len..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_registry_and_tlv() {
        let mut reg = ExtRegistry::new();
        assert_eq!(reg.register("bad", 1, 0x42..=0x44, |_, _| 0), Err(ExtError::ReservedType(0x42)));
        assert_eq!(reg.register("bad", 1, 0x50..=0x52, |_, _| 0), Err(ExtError::ReservedType(0x50)));
        reg.register("statesync.v1", 1 << 0, 0x80..=0x8f, |t, p| i32::from(t) + p.len() as i32).unwrap();
        assert_eq!(reg.register("dup", 1 << 1, 0x8f..=0x90, |_, _| 0), Err(ExtError::OverlappingRange));
        assert_eq!(reg.dispatch(1 << 0, 0x81, b"abc"), Some(0x81 + 3));
        assert_eq!(reg.dispatch(0, 0x81, b"abc"), None);

        let enc = encode_tlv(&[(0x0101, b"zstd"), (0x0102, &[2])]).unwrap();
        let dec = decode_tlv(&enc).unwrap();
        assert_eq!(dec, vec![(0x0101, &b"zstd"[..]), (0x0102, &[2u8][..])]);
        assert!(decode_tlv(&[0, 1, 0, 5, 9]).is_none());
    }
}
