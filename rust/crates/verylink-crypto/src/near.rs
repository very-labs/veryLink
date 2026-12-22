//! Wire-compatible AWDL/BLE privacy-preserving discovery hint & WinRT BLE GATT stream framing.

use crate::blake2b::Blake2b;
use crate::ct::{ct_eq, zeroize_slice};

const HINT_DOMAIN: &[u8] = b"vlink-near-hint-v1";

pub fn make_hint(static_pub: &[u8; 32], salt: &[u8; 8]) -> [u8; 16] {
    let mut ctx = Blake2b::new(16);
    ctx.update(HINT_DOMAIN);
    ctx.update(static_pub);
    ctx.update(salt);
    let mut out = [0u8; 16];
    ctx.finalize_into(&mut out);
    out
}

pub fn match_hint(static_pub: &[u8; 32], salt: &[u8; 8], hint: &[u8; 16]) -> bool {
    let mut expect = make_hint(static_pub, salt);
    let ok = ct_eq(&expect, hint);
    zeroize_slice(&mut expect);
    ok
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GattFrame<'a> {
    Open([u8; 8]),
    Data { nonce: [u8; 8], payload: &'a [u8] },
    Close([u8; 8]),
}

pub fn encode_gatt(frame: GattFrame<'_>) -> Option<Vec<u8>> {
    match frame {
        GattFrame::Open(n) => {
            let mut v = Vec::with_capacity(9);
            v.push(0x01);
            v.extend_from_slice(&n);
            Some(v)
        }
        GattFrame::Close(n) => {
            let mut v = Vec::with_capacity(9);
            v.push(0x03);
            v.extend_from_slice(&n);
            Some(v)
        }
        GattFrame::Data { nonce, payload } => {
            let len = u16::try_from(payload.len()).ok()?;
            let mut v = Vec::with_capacity(11 + payload.len());
            v.push(0x02);
            v.extend_from_slice(&nonce);
            v.extend_from_slice(&len.to_be_bytes());
            v.extend_from_slice(payload);
            Some(v)
        }
    }
}

pub fn decode_gatt(bytes: &[u8]) -> Option<GattFrame<'_>> {
    if bytes.len() < 9 {
        return None;
    }
    let nonce: [u8; 8] = bytes[1..9].try_into().ok()?;
    match bytes[0] {
        0x01 if bytes.len() == 9 => Some(GattFrame::Open(nonce)),
        0x03 if bytes.len() == 9 => Some(GattFrame::Close(nonce)),
        0x02 if bytes.len() >= 11 => {
            let len = usize::from(u16::from_be_bytes([bytes[9], bytes[10]]));
            if bytes.len() != 11 + len {
                return None;
            }
            Some(GattFrame::Data { nonce, payload: &bytes[11..] })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn near_hint_and_gatt_roundtrip() {
        let pubk = [0x22u8; 32];
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let h = make_hint(&pubk, &salt);
        assert!(match_hint(&pubk, &salt, &h));
        assert!(!match_hint(&[0x33u8; 32], &salt, &h));

        let enc = encode_gatt(GattFrame::Data { nonce: salt, payload: b"hi" }).unwrap();
        assert_eq!(decode_gatt(&enc), Some(GattFrame::Data { nonce: salt, payload: b"hi" }));
    }
}
