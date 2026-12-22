//! Wire-compatible 160-bit Crockford Base32 group PSK & zero-amplification LAN discovery.

use crate::blake2b::Blake2b;
use crate::ct::{ct_eq, is_nonzero, zeroize_slice, Secret};

pub const LAN_PROBE_LEN: usize = 600;
pub const LAN_REPLY_MAX: usize = 549;
const GROUP_DOMAIN: &[u8] = b"vlink-group-psk-v1";
const LAN_ID_DOMAIN: &[u8] = b"vlink-lan-id-v1";
const PROBE_MAGIC: &[u8; 8] = b"VLLPROBE";
const REPLY_MAGIC: &[u8; 8] = b"VLLREPLY";

fn crockford_val(c: u8) -> Option<u32> {
    match c.to_ascii_uppercase() {
        b'0'..=b'9' => Some(u32::from(c.to_ascii_uppercase() - b'0')),
        b'O' => Some(0),
        b'I' | b'L' => Some(1),
        b'A'..=b'H' => Some(10 + u32::from(c.to_ascii_uppercase() - b'A')),
        b'J'..=b'K' => Some(18 + u32::from(c.to_ascii_uppercase() - b'J')),
        b'M'..=b'N' => Some(20 + u32::from(c.to_ascii_uppercase() - b'M')),
        b'P'..=b'T' => Some(22 + u32::from(c.to_ascii_uppercase() - b'P')),
        b'V'..=b'Z' => Some(27 + u32::from(c.to_ascii_uppercase() - b'V')),
        _ => None,
    }
}

pub fn derive_group_psk(group_code: &str) -> Option<Secret<32>> {
    let mut raw = [0u8; 20];
    let (mut bits, mut bit_count, mut symbols, mut out_idx) = (0u32, 0u32, 0usize, 0usize);
    for b in group_code.bytes() {
        if matches!(b, b'-' | b' ' | b'\t') {
            continue;
        }
        let Some(v) = crockford_val(b) else { zeroize_slice(&mut raw); return None };
        if symbols >= 32 {
            zeroize_slice(&mut raw);
            return None;
        }
        bits = (bits << 5) | v;
        bit_count += 5;
        symbols += 1;
        if bit_count >= 8 {
            bit_count -= 8;
            raw[out_idx] = ((bits >> bit_count) & 0xff) as u8;
            out_idx += 1;
        }
    }
    if symbols != 32 || out_idx != 20 || !is_nonzero(&raw) {
        zeroize_slice(&mut raw);
        return None;
    }
    let mut ctx = Blake2b::new_keyed(32, &raw);
    ctx.update(GROUP_DOMAIN);
    let mut psk = [0u8; 32];
    ctx.finalize_into(&mut psk);
    zeroize_slice(&mut raw);
    Some(Secret::new(psk))
}

pub fn build_lan_probe(nonce: &[u8; 16], now_s: u64) -> [u8; LAN_PROBE_LEN] {
    let mut pkt = [0u8; LAN_PROBE_LEN];
    pkt[..8].copy_from_slice(PROBE_MAGIC);
    pkt[8..16].copy_from_slice(&now_s.to_be_bytes());
    pkt[16..32].copy_from_slice(nonce);
    pkt
}

pub fn parse_lan_probe(pkt: &[u8], now_s: u64) -> Option<[u8; 16]> {
    if pkt.len() < LAN_PROBE_LEN || &pkt[..8] != PROBE_MAGIC {
        return None;
    }
    let ts = u64::from_be_bytes(pkt[8..16].try_into().ok()?);
    if now_s.abs_diff(ts) > 120 {
        return None;
    }
    pkt[16..32].try_into().ok()
}

fn lan_tag(nonce: &[u8; 16], static_pub: &[u8; 32], tcp_port: u16, name: &[u8]) -> [u8; 16] {
    let mut ctx = Blake2b::new_keyed(16, nonce);
    ctx.update(LAN_ID_DOMAIN);
    ctx.update(static_pub);
    ctx.update(&tcp_port.to_be_bytes());
    ctx.update(&[name.len() as u8]);
    ctx.update(name);
    let mut tag = [0u8; 16];
    ctx.finalize_into(&mut tag);
    tag
}

pub fn build_lan_reply(nonce: &[u8; 16], static_pub: &[u8; 32], tcp_port: u16, name: &str) -> Option<Vec<u8>> {
    let nb = name.as_bytes();
    if tcp_port == 0 || nb.is_empty() || nb.len() >= 64 || !nb.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    let mut out = Vec::with_capacity(27 + nb.len());
    out.extend_from_slice(REPLY_MAGIC);
    out.extend_from_slice(&lan_tag(nonce, static_pub, tcp_port, nb));
    out.extend_from_slice(&tcp_port.to_be_bytes());
    out.push(nb.len() as u8);
    out.extend_from_slice(nb);
    debug_assert!(out.len() <= LAN_REPLY_MAX);
    Some(out)
}

pub fn verify_lan_reply(pkt: &[u8], nonce: &[u8; 16], expected_pub: &[u8; 32]) -> Option<(u16, String)> {
    if pkt.len() < 28 || pkt.len() > LAN_REPLY_MAX || &pkt[..8] != REPLY_MAGIC {
        return None;
    }
    let port = u16::from_be_bytes([pkt[24], pkt[25]]);
    let nlen = usize::from(pkt[26]);
    if port == 0 || nlen == 0 || nlen >= 64 || 27 + nlen != pkt.len() {
        return None;
    }
    let nb = &pkt[27..];
    if !nb.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    let mut expect = lan_tag(nonce, expected_pub, port, nb);
    let ok = ct_eq(&expect, &pkt[8..24]);
    zeroize_slice(&mut expect);
    if !ok {
        return None;
    }
    Some((port, String::from_utf8(nb.to_vec()).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_token_and_lan_discovery() {
        let p1 = derive_group_psk("ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789").unwrap();
        let p2 = derive_group_psk("abcd efgh jkmn pqrs tvwx yzOi 2345 6789").unwrap();
        assert_eq!(p1.as_bytes(), p2.as_bytes());
        assert!(derive_group_psk("0000-0000-0000-0000-0000-0000-0000-0000").is_none());

        let nonce = [7u8; 16];
        let pubk = [0xaau8; 32];
        let probe = build_lan_probe(&nonce, 1000);
        assert_eq!(parse_lan_probe(&probe, 1050), Some(nonce));
        let mut reply = build_lan_reply(&nonce, &pubk, 17033, "workstation-a").unwrap();
        assert!(reply.len() < LAN_PROBE_LEN);
        assert_eq!(verify_lan_reply(&reply, &nonce, &pubk), Some((17033, "workstation-a".into())));
        reply[25] ^= 1; // port tamper rejected
        assert!(verify_lan_reply(&reply, &nonce, &pubk).is_none());
    }
}
