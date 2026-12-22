//! Wire-compatible stateless public UDP anti-amplification Cookie (`vlink_cookie`).

use crate::blake2b::Blake2b;
use crate::ct::{ct_eq, is_nonzero, zeroize_slice};
use std::net::IpAddr;

pub const COOKIE_LEN: usize = 16;
pub const COOKIE_EPOCH_S: u64 = 30;
const DOMAIN: &[u8] = b"vlink-udp-cookie-v1";

fn mint_epoch(secret: &[u8; 32], epoch: u64, addr: IpAddr, port: u16) -> Option<[u8; COOKIE_LEN]> {
    if !is_nonzero(secret) {
        return None;
    }
    let (addr_bytes, addr_len): ([u8; 16], usize) = match addr {
        IpAddr::V4(v4) => {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&v4.octets());
            (b, 4)
        }
        IpAddr::V6(v6) => (v6.octets(), 16),
    };
    let mut meta = [0u8; 11];
    meta[..8].copy_from_slice(&epoch.to_be_bytes());
    meta[8..10].copy_from_slice(&port.to_be_bytes());
    meta[10] = addr_len as u8;

    let mut ctx = Blake2b::new_keyed(COOKIE_LEN, secret);
    ctx.update(DOMAIN);
    ctx.update(&meta);
    ctx.update(&addr_bytes[..addr_len]);
    let mut out = [0u8; COOKIE_LEN];
    ctx.finalize_into(&mut out);
    Some(out)
}

/// `now_s` MUST be monotonic seconds (`CLOCK_MONOTONIC`).
pub fn mint(secret: &[u8; 32], now_s: u64, addr: IpAddr, port: u16) -> Option<[u8; COOKIE_LEN]> {
    mint_epoch(secret, now_s / COOKIE_EPOCH_S, addr, port)
}

/// Constant-time verification accepting current and previous 30s epoch bucket.
pub fn verify(secret: &[u8; 32], now_s: u64, addr: IpAddr, port: u16, cookie: &[u8; COOKIE_LEN]) -> bool {
    let epoch = now_s / COOKIE_EPOCH_S;
    let Some(mut cur) = mint_epoch(secret, epoch, addr, port) else { return false };
    let ok_cur = ct_eq(&cur, cookie);
    let mut ok_prev = false;
    if epoch > 0 {
        if let Some(mut prev) = mint_epoch(secret, epoch - 1, addr, port) {
            ok_prev = ct_eq(&prev, cookie);
            zeroize_slice(&mut prev);
        }
    }
    zeroize_slice(&mut cur);
    ok_cur | ok_prev
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn cookie_epoch_and_spoof_rejection() {
        let secret = [0x3cu8; 32];
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let spoof = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let ck = mint(&secret, 1000, ip, 45678).unwrap();
        assert!(verify(&secret, 1005, ip, 45678, &ck));
        assert!(verify(&secret, 1030, ip, 45678, &ck));
        assert!(!verify(&secret, 1070, ip, 45678, &ck));
        assert!(!verify(&secret, 1005, spoof, 45678, &ck));
        assert!(!verify(&secret, 1005, ip, 45679, &ck));
        assert!(mint(&[0u8; 32], 1000, ip, 45678).is_none());
    }
}
