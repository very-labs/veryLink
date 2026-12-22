//! QUIC RFC 9000 variable-length integer & backward-compatible channel ID codec.

pub const VARINT_MAX: u64 = (1u64 << 62) - 1;

/// Encode a 62-bit unsigned integer into QUIC varint format. Returns bytes written (1, 2, 4, or 8).
pub fn encode_varint(v: u64, out: &mut [u8]) -> Option<usize> {
    if v > VARINT_MAX {
        return None;
    }
    if v < (1u64 << 6) {
        if out.is_empty() {
            return None;
        }
        out[0] = v as u8;
        Some(1)
    } else if v < (1u64 << 14) {
        if out.len() < 2 {
            return None;
        }
        let b = ((v as u16) | 0x4000).to_be_bytes();
        out[..2].copy_from_slice(&b);
        Some(2)
    } else if v < (1u64 << 30) {
        if out.len() < 4 {
            return None;
        }
        let b = ((v as u32) | 0x8000_0000).to_be_bytes();
        out[..4].copy_from_slice(&b);
        Some(4)
    } else {
        if out.len() < 8 {
            return None;
        }
        let b = (v | 0xc000_0000_0000_0000).to_be_bytes();
        out[..8].copy_from_slice(&b);
        Some(8)
    }
}

/// Decode a QUIC varint. Returns `(value, bytes_consumed)`.
pub fn decode_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &input[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Backward-compatible channel ID codec:
/// - `1..=255` encodes as 1 single legacy byte;
/// - `>= 256` encodes as `0x00` escape byte followed by QUIC varint.
pub fn encode_channel_id(ch: u32, out: &mut [u8]) -> Option<usize> {
    if ch == 0 {
        return None;
    }
    if ch <= 255 {
        if out.is_empty() {
            return None;
        }
        out[0] = ch as u8;
        Some(1)
    } else {
        if out.is_empty() {
            return None;
        }
        out[0] = 0x00;
        let n = encode_varint(u64::from(ch), &mut out[1..])?;
        Some(1 + n)
    }
}

pub fn decode_channel_id(input: &[u8]) -> Option<(u32, usize)> {
    let first = *input.first()?;
    if first != 0 {
        return Some((u32::from(first), 1));
    }
    let (v, n) = decode_varint(&input[1..])?;
    if v < 256 || v > u64::from(u32::MAX) {
        return None;
    }
    Some((v as u32, 1 + n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_and_channel_roundtrip() {
        let mut buf = [0u8; 16];
        for v in [0u64, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, VARINT_MAX] {
            let n = encode_varint(v, &mut buf).unwrap();
            let (out, m) = decode_varint(&buf[..n]).unwrap();
            assert_eq!((v, n), (out, m));
        }
        assert!(encode_varint(VARINT_MAX + 1, &mut buf).is_none());

        assert_eq!(encode_channel_id(1, &mut buf), Some(1));
        assert_eq!(decode_channel_id(&buf[..1]), Some((1, 1)));
        let n = encode_channel_id(512, &mut buf).unwrap();
        assert_eq!(buf[0], 0x00);
        assert_eq!(decode_channel_id(&buf[..n]), Some((512, n)));
        assert!(decode_channel_id(&[0x00, 0x05]).is_none()); // non-canonical <256 escape rejected
    }
}
