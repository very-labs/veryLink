//! Wire-compatible `VLH1` signed DIRECT_SDK Handoff Tokens (`vlink_handoff`).

use crate::blake2b::Blake2b;
use crate::ct::{ct_eq, is_nonzero, zeroize_slice};

pub const MAX_CANDS: usize = 4;
pub const MAC_LEN: usize = 32;
pub const MAX_WIRE: usize = 768;
const MAGIC_V1: &[u8; 4] = b"VLH1";
const DOMAIN_V1: &[u8] = b"vlink-handoff-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffCand {
    pub tier: u8,
    pub port: u16,
    pub host: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffToken {
    pub service: String,
    pub target_pub: String,
    pub client_pub: String,
    pub role: String,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub cands: Vec<HandoffCand>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_token_str(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn is_valid_role(s: &str) -> bool {
    matches!(s, "guest" | "member" | "operator" | "admin")
}

fn compute_mac(key: &[u8; 32], body: &[u8]) -> [u8; MAC_LEN] {
    let mut ctx = Blake2b::new_keyed(MAC_LEN, key);
    ctx.update(DOMAIN_V1);
    ctx.update(body);
    let mut mac = [0u8; MAC_LEN];
    ctx.finalize_into(&mut mac);
    mac
}

pub fn issue_v1(item: &HandoffToken, gateway_key: &[u8; 32]) -> Option<Vec<u8>> {
    let token = item;
    if !is_nonzero(gateway_key)
        || !is_valid_token_str(&token.service) || token.service.len() >= 64
        || !is_valid_role(&token.role)
        || !is_hex64(&token.target_pub) || !is_hex64(&token.client_pub)
        || token.expires_ms <= token.issued_ms
        || (token.expires_ms - token.issued_ms) > 3_600_000
        || token.cands.is_empty() || token.cands.len() > MAX_CANDS
    {
        return None;
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(MAGIC_V1);
    out.extend_from_slice(&token.issued_ms.to_be_bytes());
    out.extend_from_slice(&token.expires_ms.to_be_bytes());
    out.extend_from_slice(token.target_pub.as_bytes());
    out.extend_from_slice(token.client_pub.as_bytes());
    out.push(token.service.len() as u8);
    out.push(token.role.len() as u8);
    out.push(token.cands.len() as u8);
    out.extend_from_slice(token.service.as_bytes());
    out.extend_from_slice(token.role.as_bytes());
    for c in &token.cands {
        if c.tier > 3 || c.port == 0 || !is_valid_token_str(&c.host) || c.host.len() >= 64 {
            return None;
        }
        out.push(c.tier);
        out.extend_from_slice(&c.port.to_be_bytes());
        out.push(c.host.len() as u8);
        out.extend_from_slice(c.host.as_bytes());
    }
    if out.len() + MAC_LEN > MAX_WIRE {
        return None;
    }
    let mut mac = compute_mac(gateway_key, &out);
    out.extend_from_slice(&mac);
    zeroize_slice(&mut mac);
    Some(out)
}

pub fn verify_v1(
    wire: &[u8],
    gateway_key: &[u8; 32],
    now_ms: u64,
    expected_service: Option<&str>,
    expected_client_pub: Option<&str>,
) -> Option<HandoffToken> {
    if !is_nonzero(gateway_key) || wire.len() < 151 + MAC_LEN || wire.len() > MAX_WIRE {
        return None;
    }
    let body_len = wire.len() - MAC_LEN;
    let body = &wire[..body_len];
    let mut expect_mac = compute_mac(gateway_key, body);
    let ok = ct_eq(&expect_mac, &wire[body_len..]);
    zeroize_slice(&mut expect_mac);
    if !ok || &body[..4] != MAGIC_V1 {
        return None;
    }

    let issued_ms = u64::from_be_bytes(body[4..12].try_into().ok()?);
    let expires_ms = u64::from_be_bytes(body[12..20].try_into().ok()?);
    let target_pub = std::str::from_utf8(&body[20..84]).ok()?.to_string();
    let client_pub = std::str::from_utf8(&body[84..148]).ok()?.to_string();
    let slen = usize::from(body[148]);
    let rlen = usize::from(body[149]);
    let ccount = usize::from(body[150]);
    if slen == 0 || slen >= 64 || rlen == 0 || rlen >= 16 || ccount == 0 || ccount > MAX_CANDS
        || !is_hex64(&target_pub) || !is_hex64(&client_pub)
    {
        return None;
    }
    let mut pos = 151;
    if pos + slen + rlen > body_len {
        return None;
    }
    let service = std::str::from_utf8(&body[pos..pos + slen]).ok()?.to_string();
    pos += slen;
    let role = std::str::from_utf8(&body[pos..pos + rlen]).ok()?.to_string();
    pos += rlen;
    if !is_valid_token_str(&service) || !is_valid_role(&role) {
        return None;
    }
    let mut cands = Vec::with_capacity(ccount);
    for _ in 0..ccount {
        if pos + 4 > body_len {
            return None;
        }
        let tier = body[pos];
        let port = u16::from_be_bytes([body[pos + 1], body[pos + 2]]);
        let hlen = usize::from(body[pos + 3]);
        pos += 4;
        if tier > 3 || port == 0 || hlen == 0 || hlen >= 64 || pos + hlen > body_len {
            return None;
        }
        let host = std::str::from_utf8(&body[pos..pos + hlen]).ok()?.to_string();
        pos += hlen;
        if !is_valid_token_str(&host) {
            return None;
        }
        cands.push(HandoffCand { tier, port, host });
    }
    if pos != body_len || expires_ms <= issued_ms || (expires_ms - issued_ms) > 3_600_000
        || (issued_ms > now_ms && (issued_ms - now_ms) > 5_000) || now_ms >= expires_ms
    {
        return None;
    }
    if expected_service.is_some_and(|es| es != service) {
        return None;
    }
    if expected_client_pub.is_some_and(|ec| ec != client_pub) {
        return None;
    }
    Some(HandoffToken { service, target_pub, client_pub, role, issued_ms, expires_ms, cands })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_v1_roundtrip_and_guards() {
        let key = [0x5au8; 32];
        let tok = HandoffToken {
            service: "home/media/stream".into(),
            target_pub: "a".repeat(64),
            client_pub: "b".repeat(64),
            role: "member".into(),
            issued_ms: 1_750_000_000_000,
            expires_ms: 1_750_000_300_000,
            cands: vec![HandoffCand { tier: 1, port: 18090, host: "2001:db8::1".into() }],
        };
        let mut wire = issue_v1(&tok, &key).unwrap();
        let parsed = verify_v1(&wire, &key, 1_750_000_010_000, Some("home/media/stream"), Some(&tok.client_pub)).unwrap();
        assert_eq!(parsed, tok);
        // Bounded +-5s clock skew accepted; >5s early rejected
        assert!(verify_v1(&wire, &key, 1_749_999_996_000, None, None).is_some());
        assert!(verify_v1(&wire, &key, 1_749_999_994_000, None, None).is_none());
        // 1-bit tamper rejected
        wire[10] ^= 1;
        assert!(verify_v1(&wire, &key, 1_750_000_010_000, None, None).is_none());
    }
}
