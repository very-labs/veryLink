//! Pure-safe (`#![forbid(unsafe_code)]`) Userspace RFC 1928 SOCKS5 & SSRF Guard Plugin (`docs/34`),
//! matching `modules/mesh_socks/include/vlink_mesh_socks.h` & `src/mesh/mesh_socks.c`.

use crate::mesh_ctrl::{MeshNode, MeshRoster};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SocksReply {
    Ok = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    NetUnreachable = 0x03,
    HostUnreachable = 0x04,
    CmdUnsupported = 0x07,
    AtypUnsupported = 0x08,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksAddr {
    Ipv4([u8; 4]),
    Domain(String),
    Ipv6([u8; 16]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksTarget {
    pub addr: SocksAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocksPolicy {
    pub allow_loopback: bool,
    pub allow_private_lan: bool,
    pub allow_exit_node: bool,
}

impl Default for SocksPolicy {
    fn default() -> Self {
        Self { allow_loopback: false, allow_private_lan: true, allow_exit_node: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus<T> {
    Incomplete,
    Complete(usize, T),
    Error(SocksReply),
}

pub fn parse_greeting(buf: &[u8]) -> Result<Option<(usize, [u8; 2])>, [u8; 2]> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != 0x05 || buf[1] == 0 {
        return Err([0x05, 0xff]);
    }
    let nmethods = buf[1] as usize;
    if buf.len() < 2 + nmethods {
        return Ok(None);
    }
    if buf[2..2 + nmethods].contains(&0x00) {
        Ok(Some((2 + nmethods, [0x05, 0x00])))
    } else {
        Err([0x05, 0xff])
    }
}

fn valid_domain_bytes(s: &[u8]) -> bool {
    if s.is_empty() || s.len() >= 255 || s[0] == b'.' || s[0] == b'-' {
        return false;
    }
    s.iter().all(|c| matches!(c, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_'))
}

pub fn parse_connect(buf: &[u8]) -> ParseStatus<SocksTarget> {
    if buf.len() < 4 {
        return ParseStatus::Incomplete;
    }
    if buf[0] != 0x05 || buf[2] != 0x00 {
        return ParseStatus::Error(SocksReply::GeneralFailure);
    }
    if buf[1] != 0x01 {
        return ParseStatus::Error(SocksReply::CmdUnsupported);
    }
    let (need, addr, port) = match buf[3] {
        0x01 => {
            if buf.len() < 10 { return ParseStatus::Incomplete; }
            (10, SocksAddr::Ipv4(buf[4..8].try_into().unwrap()), u16::from_be_bytes([buf[8], buf[9]]))
        }
        0x04 => {
            if buf.len() < 22 { return ParseStatus::Incomplete; }
            (22, SocksAddr::Ipv6(buf[4..20].try_into().unwrap()), u16::from_be_bytes([buf[20], buf[21]]))
        }
        0x03 => {
            if buf.len() < 5 { return ParseStatus::Incomplete; }
            let dlen = buf[4] as usize;
            if dlen == 0 || dlen >= 255 {
                return ParseStatus::Error(SocksReply::AtypUnsupported);
            }
            let need = 5 + dlen + 2;
            if buf.len() < need { return ParseStatus::Incomplete; }
            let raw = &buf[5..5 + dlen];
            if !valid_domain_bytes(raw) {
                return ParseStatus::Error(SocksReply::NotAllowed);
            }
            let lower = String::from_utf8_lossy(raw).to_ascii_lowercase();
            let trimmed = lower.trim_end_matches('.');
            if trimmed.is_empty() {
                return ParseStatus::Error(SocksReply::NotAllowed);
            }
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            (need, SocksAddr::Domain(trimmed.to_string()), port)
        }
        _ => return ParseStatus::Error(SocksReply::AtypUnsupported),
    };
    if port == 0 {
        return ParseStatus::Error(SocksReply::NotAllowed);
    }
    ParseStatus::Complete(need, SocksTarget { addr, port })
}

pub fn build_reply(rep: SocksReply) -> [u8; 10] {
    [0x05, rep as u8, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn parse_literal_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Reject leading zeros (e.g. "010.8.8.8") to prevent decimal-vs-octal getaddrinfo SSRF bypass
        if p.len() > 1 && p.as_bytes()[0] == b'0' {
            return None;
        }
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() { None } else { Some(out) }
}

fn has_numeric_or_hex_tld(s: &str) -> bool {
    let tld = s.rsplit('.').next().unwrap_or("");
    if tld.is_empty() {
        return true;
    }
    if let Some(hex) = tld.strip_prefix("0x").or_else(|| tld.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    tld.bytes().all(|b| b.is_ascii_digit())
}

fn route_ipv4<'a>(
    ip: [u8; 4],
    policy: &SocksPolicy,
    roster: Option<&'a MeshRoster>,
) -> (SocksReply, Option<&'a MeshNode>) {
    if ip[0] == 100 && (ip[1] & 0xc0) == 64 {
        return match roster.and_then(|r| r.lookup_vip(ip)) {
            Some(n) => (SocksReply::Ok, Some(n)),
            None => (SocksReply::HostUnreachable, None),
        };
    }
    if ip[0] == 127 || ip[0] == 0 {
        return (if policy.allow_loopback { SocksReply::Ok } else { SocksReply::NotAllowed }, None);
    }
    if (ip[0] == 169 && ip[1] == 254) || ip[0] >= 224 {
        return (SocksReply::NotAllowed, None);
    }
    let is_priv = ip[0] == 10 || (ip[0] == 172 && (ip[1] & 0xf0) == 16) || (ip[0] == 192 && ip[1] == 168);
    if is_priv {
        return (if policy.allow_private_lan { SocksReply::Ok } else { SocksReply::NotAllowed }, None);
    }
    (if policy.allow_exit_node { SocksReply::Ok } else { SocksReply::NotAllowed }, None)
}

pub fn route<'a>(
    target: &SocksTarget,
    policy: &SocksPolicy,
    roster: Option<&'a MeshRoster>,
) -> (SocksReply, Option<&'a MeshNode>) {
    if target.port == 0 {
        return (SocksReply::NotAllowed, None);
    }
    match &target.addr {
        SocksAddr::Ipv4(ip) => route_ipv4(*ip, policy, roster),
        SocksAddr::Domain(raw) => {
            let lower = raw.to_ascii_lowercase();
            let dom = lower.trim_end_matches('.');
            if dom.is_empty() {
                return (SocksReply::NotAllowed, None);
            }
            if let Some(v4) = parse_literal_ipv4(dom) {
                return route_ipv4(v4, policy, roster);
            }
            if dom == "localhost" || dom.ends_with(".localhost") {
                return (if policy.allow_loopback { SocksReply::Ok } else { SocksReply::NotAllowed }, None);
            }
            if has_numeric_or_hex_tld(dom) {
                return (SocksReply::NotAllowed, None);
            }
            if dom.ends_with(".vlink") || !dom.contains('.') {
                return match roster.and_then(|r| r.lookup_host(dom)) {
                    Some(n) => (SocksReply::Ok, Some(n)),
                    None => (SocksReply::HostUnreachable, None),
                };
            }
            (if policy.allow_exit_node { SocksReply::Ok } else { SocksReply::NotAllowed }, None)
        }
        SocksAddr::Ipv6(ip) => {
            let is_lo_unspec = ip[..15].iter().all(|&b| b == 0) && (ip[15] == 0 || ip[15] == 1);
            if is_lo_unspec {
                return (if policy.allow_loopback { SocksReply::Ok } else { SocksReply::NotAllowed }, None);
            }
            if ip[..10].iter().all(|&b| b == 0) && ip[10] == 0xff && ip[11] == 0xff {
                return route_ipv4([ip[12], ip[13], ip[14], ip[15]], policy, roster);
            }
            // Reject IPv4-compatible ::/96 and IPv4-translated ::ffff:0:0:0/96 (embedded IPv4 SSRF)
            if ip[..12].iter().all(|&b| b == 0)
                || (ip[..8].iter().all(|&b| b == 0) && ip[8] == 0xff && ip[9] == 0xff && ip[10] == 0 && ip[11] == 0)
            {
                return (SocksReply::NotAllowed, None);
            }
            // Reject 6to4 (2002::/16) and Teredo (2001::/32) which embed arbitrary IPv4 targets
            if (ip[0] == 0x20 && ip[1] == 0x02)
                || (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x00 && ip[3] == 0x00)
            {
                return (SocksReply::NotAllowed, None);
            }
            if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
                return (SocksReply::NotAllowed, None); // NAT64 64:ff9b::/96
            }
            // Unconditionally reject AWS EC2 IPv6 IMDS (fd00:ec2::/32) BEFORE fc00::/7 private LAN check
            if ip[0] == 0xfd && ip[1] == 0x00 && ip[2] == 0x0e && ip[3] == 0xc2 {
                return (SocksReply::NotAllowed, None);
            }
            if (ip[0] == 0xfe && (ip[1] & 0x80) == 0x80) || ip[0] == 0xff {
                return (SocksReply::NotAllowed, None);
            }
            if (ip[0] & 0xfe) == 0xfc {
                return (if policy.allow_private_lan { SocksReply::Ok } else { SocksReply::NotAllowed }, None);
            }
            (if policy.allow_exit_node { SocksReply::Ok } else { SocksReply::NotAllowed }, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_magicdns_and_ssrf_guards_match_c() {
        let mut r = MeshRoster::new(None);
        r.upsert(&"a".repeat(64), "nas", "home", "admin", true, 1).unwrap();
        let pol = SocksPolicy { allow_loopback: false, allow_private_lan: true, allow_exit_node: true };

        let req = b"\x05\x01\x00\x03\x09nas.vlink\x1f\xa0";
        let ParseStatus::Complete(_, tgt) = parse_connect(req) else { panic!("expected complete") };
        let (rep, peer) = route(&tgt, &pol, Some(&r));
        assert_eq!(rep, SocksReply::Ok);
        assert_eq!(peer.unwrap().hostname, "nas");

        for bad in ["localhost.", "127.0.0.1", "0x7f.1", "169.254.169.254", "2130706433", "010.8.8.8", "012.0.0.1"] {
            let t = SocksTarget { addr: SocksAddr::Domain(bad.into()), port: 80 };
            assert_eq!(route(&t, &pol, Some(&r)).0, SocksReply::NotAllowed, "should block {bad}");
        }
        let mapped = SocksTarget { addr: SocksAddr::Ipv6([0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1]), port: 80 };
        assert_eq!(route(&mapped, &pol, Some(&r)).0, SocksReply::NotAllowed);
    }
}
