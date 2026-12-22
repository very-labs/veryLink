//! Pure-safe (`#![forbid(unsafe_code)]`) Federated Mesh Control & MagicDNS Plugin (`docs/34`),
//! wire-identical to `modules/mesh_ctrl/include/vlink_mesh_ctrl.h` & `src/mesh/mesh_ctrl.c`.

use verylink_crypto::blake2b::Blake2b;
use verylink_crypto::ct::{ct_eq, zeroize_slice};

pub const MESH_CAP_BIT: u32 = 1 << 16;
pub const MESH_MSG_MIN: u8 = 0x90;
pub const MESH_MSG_HELLO: u8 = 0x90;
pub const MESH_MSG_UPSERT: u8 = 0x91;
pub const MESH_MSG_REVOKE: u8 = 0x92;
pub const MESH_MSG_SDP_SIGNAL: u8 = 0x93;
pub const MESH_MSG_MAX: u8 = 0x9f;

pub const MESH_MAX_NODES: usize = 64;
pub const MESH_MAX_REVOKED: usize = 128;
pub const MESH_MAX_SDP: usize = 4096;
pub const MESH_MAC_LEN: usize = 32;

const VIP_DOMAIN: &[u8] = b"vlink-mesh-vip-v1";
const CTRL_DOMAIN: &[u8] = b"vlink-mesh-ctrl-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshError {
    InvalidInput,
    AuthFailed,
    DuplicateHostname,
    VipCollision,
    Revoked,
    StaleGeneration,
    Full,
    UnknownPeer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshNode {
    pub pubkey: String,
    pub hostname: String,
    pub site_id: String,
    pub role: String,
    pub vip: [u8; 4],
    pub last_seen_ms: u64,
    pub upsert_gen: u64,
    pub is_exit_node: bool,
}

pub fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn valid_label(s: &str) -> bool {
    if s.is_empty() || s.len() >= 32 || s == "localhost" {
        return false;
    }
    let b = s.as_bytes();
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    b.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub fn valid_role(s: &str) -> bool {
    matches!(s, "guest" | "member" | "operator" | "admin")
}

fn is_nonzero_key(k: &[u8; 32]) -> bool {
    k.iter().fold(0u8, |acc, &b| acc | b) != 0
}

/// Deterministic `100.64.0.1..100.127.255.254` CGNAT IPv4 matching C `vlink_mesh_derive_vip`.
pub fn derive_vip(pubkey: &str) -> Result<[u8; 4], MeshError> {
    if !valid_hex64(pubkey) {
        return Err(MeshError::InvalidInput);
    }
    let mut b2 = Blake2b::new(16);
    b2.update(VIP_DOMAIN);
    b2.update(pubkey.as_bytes());
    let mut h = [0u8; 16];
    b2.finalize_into(&mut h);
    let b1 = 64u8 + (h[0] & 63u8);
    let b2_oct = h[1];
    let mut b3 = h[2];
    if (b2_oct == 0 && b3 == 0) || (b2_oct == 255 && b3 == 255) {
        b3 = 1;
    }
    Ok([100, b1, b2_oct, b3])
}

fn ctrl_mac(key: &[u8; 32], msg_type: u8, body: &[u8]) -> [u8; MESH_MAC_LEN] {
    let mut b2 = Blake2b::new_keyed(MESH_MAC_LEN, key);
    b2.update(CTRL_DOMAIN);
    b2.update(&[msg_type]);
    b2.update(body);
    let mut out = [0u8; MESH_MAC_LEN];
    b2.finalize_into(&mut out);
    out
}

pub struct MeshRoster {
    nodes: Vec<MeshNode>,
    revoked_keys: Vec<String>,
    revocation_gen: u64,
    ctrl_key: Option<[u8; 32]>,
    auth_peer: Option<String>,
}

impl core::fmt::Debug for MeshRoster {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MeshRoster")
            .field("nodes", &self.nodes.len())
            .field("revoked_keys", &self.revoked_keys.len())
            .field("revocation_gen", &self.revocation_gen)
            .field("has_ctrl_key", &self.ctrl_key.is_some())
            .finish()
    }
}

impl Drop for MeshRoster {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.ctrl_key {
            zeroize_slice(k);
        }
    }
}

impl MeshRoster {
    pub fn new(ctrl_key: Option<[u8; 32]>) -> Self {
        let valid_key = ctrl_key.filter(is_nonzero_key);
        Self {
            nodes: Vec::new(),
            revoked_keys: Vec::new(),
            revocation_gen: 0,
            ctrl_key: valid_key,
            auth_peer: None,
        }
    }

    pub fn set_auth_peer(&mut self, peer_pubkey: Option<&str>) -> Result<(), MeshError> {
        match peer_pubkey {
            None | Some("") => {
                self.auth_peer = None;
                Ok(())
            }
            Some(pub_hex) => {
                if !valid_hex64(pub_hex) {
                    return Err(MeshError::InvalidInput);
                }
                self.auth_peer = Some(pub_hex.to_string());
                Ok(())
            }
        }
    }

    pub fn revocation_gen(&self) -> u64 {
        self.revocation_gen
    }

    pub fn is_revoked(&self, pubkey: &str) -> bool {
        valid_hex64(pubkey) && self.revoked_keys.iter().any(|k| k == pubkey)
    }

    pub fn upsert(
        &mut self,
        pubkey: &str,
        hostname: &str,
        site_id: &str,
        role: &str,
        is_exit_node: bool,
        now_ms: u64,
    ) -> Result<[u8; 4], MeshError> {
        if !valid_hex64(pubkey) || !valid_label(hostname) || !valid_label(site_id) || !valid_role(role) {
            return Err(MeshError::InvalidInput);
        }
        if self.is_revoked(pubkey) {
            return Err(MeshError::Revoked);
        }
        if self.nodes.iter().any(|n| n.hostname == hostname && n.pubkey != pubkey) {
            return Err(MeshError::DuplicateHostname);
        }
        let vip = derive_vip(pubkey)?;
        if self.nodes.iter().any(|n| n.vip == vip && n.pubkey != pubkey) {
            return Err(MeshError::VipCollision);
        }
        if let Some(existing) = self.nodes.iter_mut().find(|n| n.pubkey == pubkey) {
            existing.hostname = hostname.to_string();
            existing.site_id = site_id.to_string();
            existing.role = role.to_string();
            existing.vip = vip;
            existing.is_exit_node = is_exit_node;
            if now_ms != 0 {
                existing.last_seen_ms = now_ms;
            }
            return Ok(vip);
        }
        if self.nodes.len() >= MESH_MAX_NODES {
            return Err(MeshError::Full);
        }
        self.nodes.push(MeshNode {
            pubkey: pubkey.to_string(),
            hostname: hostname.to_string(),
            site_id: site_id.to_string(),
            role: role.to_string(),
            vip,
            last_seen_ms: now_ms,
            upsert_gen: 0,
            is_exit_node,
        });
        Ok(vip)
    }

    pub fn revoke(&mut self, pubkey: &str, new_gen: u64) -> Result<(), MeshError> {
        if !valid_hex64(pubkey) {
            return Err(MeshError::InvalidInput);
        }
        if new_gen <= self.revocation_gen || new_gen == u64::MAX {
            return Err(MeshError::StaleGeneration);
        }
        if !self.revoked_keys.iter().any(|k| k == pubkey) {
            if self.revoked_keys.len() >= MESH_MAX_REVOKED {
                return Err(MeshError::Full);
            }
            self.revoked_keys.push(pubkey.to_string());
        }
        self.revocation_gen = new_gen;
        self.nodes.retain(|n| n.pubkey != pubkey);
        Ok(())
    }

    pub fn lookup_host(&self, name: &str) -> Option<&MeshNode> {
        if name.is_empty() || name.len() >= 48 {
            return None;
        }
        let lower = name.to_ascii_lowercase();
        let trimmed = lower.strip_suffix('.').unwrap_or(&lower);
        let label = trimmed.strip_suffix(".vlink").unwrap_or(trimmed);
        if !valid_label(label) {
            return None;
        }
        self.nodes.iter().find(|n| n.hostname == label)
    }

    pub fn lookup_vip(&self, vip: [u8; 4]) -> Option<&MeshNode> {
        self.nodes.iter().find(|n| n.vip == vip)
    }

    pub fn lookup_key(&self, pubkey: &str) -> Option<&MeshNode> {
        if !valid_hex64(pubkey) {
            return None;
        }
        self.nodes.iter().find(|n| n.pubkey == pubkey)
    }

    pub fn encode_hello(pubkey: &str, now_ms: u64) -> Result<Vec<u8>, MeshError> {
        if !valid_hex64(pubkey) {
            return Err(MeshError::InvalidInput);
        }
        let mut out = Vec::with_capacity(72);
        out.extend_from_slice(pubkey.as_bytes());
        out.extend_from_slice(&now_ms.to_be_bytes());
        Ok(out)
    }

    pub fn encode_upsert(node: &MeshNode, ctrl_key: &[u8; 32]) -> Result<Vec<u8>, MeshError> {
        if !is_nonzero_key(ctrl_key)
            || !valid_hex64(&node.pubkey)
            || !valid_label(&node.hostname)
            || !valid_label(&node.site_id)
            || !valid_role(&node.role)
            || node.upsert_gen == u64::MAX
        {
            return Err(MeshError::InvalidInput);
        }
        let gen = if node.upsert_gen == 0 { 1 } else { node.upsert_gen };
        let mut out = Vec::with_capacity(76 + node.hostname.len() + node.site_id.len() + node.role.len() + MESH_MAC_LEN);
        out.extend_from_slice(node.pubkey.as_bytes());
        out.push(u8::from(node.is_exit_node));
        out.push(node.hostname.len() as u8);
        out.push(node.site_id.len() as u8);
        out.push(node.role.len() as u8);
        out.extend_from_slice(&gen.to_be_bytes());
        out.extend_from_slice(node.hostname.as_bytes());
        out.extend_from_slice(node.site_id.as_bytes());
        out.extend_from_slice(node.role.as_bytes());
        let mac = ctrl_mac(ctrl_key, MESH_MSG_UPSERT, &out);
        out.extend_from_slice(&mac);
        Ok(out)
    }

    pub fn encode_revoke(pubkey: &str, gen: u64, ctrl_key: &[u8; 32]) -> Result<Vec<u8>, MeshError> {
        if !valid_hex64(pubkey) || !is_nonzero_key(ctrl_key) {
            return Err(MeshError::InvalidInput);
        }
        let mut out = Vec::with_capacity(72 + MESH_MAC_LEN);
        out.extend_from_slice(pubkey.as_bytes());
        out.extend_from_slice(&gen.to_be_bytes());
        let mac = ctrl_mac(ctrl_key, MESH_MSG_REVOKE, &out);
        out.extend_from_slice(&mac);
        Ok(out)
    }

    pub fn encode_sdp(from_pubkey: &str, sdp: &[u8]) -> Result<Vec<u8>, MeshError> {
        if !valid_hex64(from_pubkey) || sdp.is_empty() || sdp.len() > MESH_MAX_SDP {
            return Err(MeshError::InvalidInput);
        }
        let mut out = Vec::with_capacity(66 + sdp.len());
        out.extend_from_slice(from_pubkey.as_bytes());
        out.extend_from_slice(&(sdp.len() as u16).to_be_bytes());
        out.extend_from_slice(sdp);
        Ok(out)
    }

    fn verify_mac<'a>(&self, msg_type: u8, payload: &'a [u8]) -> Result<&'a [u8], MeshError> {
        let key = self.ctrl_key.as_ref().ok_or(MeshError::AuthFailed)?;
        if payload.len() <= MESH_MAC_LEN {
            return Err(MeshError::AuthFailed);
        }
        let (body, tag) = payload.split_at(payload.len() - MESH_MAC_LEN);
        let mut expect = ctrl_mac(key, msg_type, body);
        let ok = ct_eq(&expect, tag);
        zeroize_slice(&mut expect);
        if ok { Ok(body) } else { Err(MeshError::AuthFailed) }
    }

    /// Dispatch a wire frame (`0x90..0x93`), returning `Ok(Some((from_pubkey, sdp)))` on `0x93 SDP_SIGNAL`.
    pub fn dispatch(&mut self, msg_type: u8, payload: &[u8]) -> Result<Option<(String, Vec<u8>)>, MeshError> {
        match msg_type {
            MESH_MSG_HELLO => {
                if payload.len() != 72 {
                    return Err(MeshError::InvalidInput);
                }
                let pubkey = core::str::from_utf8(&payload[..64]).map_err(|_| MeshError::InvalidInput)?;
                if !valid_hex64(pubkey) {
                    return Err(MeshError::InvalidInput);
                }
                if self.is_revoked(pubkey) {
                    return Err(MeshError::Revoked);
                }
                if self.auth_peer.as_deref().is_some_and(|p| p != pubkey) {
                    return Err(MeshError::AuthFailed);
                }
                let ts = u64::from_be_bytes(payload[64..72].try_into().unwrap());
                if ts == 0 || ts == u64::MAX {
                    return Err(MeshError::InvalidInput);
                }
                let node = self.nodes.iter_mut().find(|n| n.pubkey == pubkey).ok_or(MeshError::UnknownPeer)?;
                if ts > node.last_seen_ms {
                    node.last_seen_ms = ts;
                }
                Ok(None)
            }
            MESH_MSG_UPSERT => {
                // O(1) length bound BEFORE hashing to prevent large-frame MAC DoS
                if payload.len() < 76 + MESH_MAC_LEN || payload.len() > 208 + MESH_MAC_LEN {
                    return Err(MeshError::InvalidInput);
                }
                let body = self.verify_mac(msg_type, payload)?;
                let pubkey = core::str::from_utf8(&body[..64]).map_err(|_| MeshError::InvalidInput)?;
                let is_exit = body[64] != 0;
                let (hl, sl, rl) = (body[65] as usize, body[66] as usize, body[67] as usize);
                let gen = u64::from_be_bytes(body[68..76].try_into().unwrap());
                if gen == 0 || gen == u64::MAX {
                    return Err(MeshError::StaleGeneration);
                }
                if hl == 0 || sl == 0 || rl == 0 || 76 + hl + sl + rl != body.len() {
                    return Err(MeshError::InvalidInput);
                }
                let hbytes = &body[76..76 + hl];
                let sbytes = &body[76 + hl..76 + hl + sl];
                let rbytes = &body[76 + hl + sl..];
                if hbytes.contains(&0) || sbytes.contains(&0) || rbytes.contains(&0) {
                    return Err(MeshError::InvalidInput);
                }
                let host = core::str::from_utf8(hbytes).map_err(|_| MeshError::InvalidInput)?;
                let site = core::str::from_utf8(sbytes).map_err(|_| MeshError::InvalidInput)?;
                let role = core::str::from_utf8(rbytes).map_err(|_| MeshError::InvalidInput)?;
                if self.lookup_key(pubkey).is_some_and(|existing| gen <= existing.upsert_gen) {
                    return Err(MeshError::StaleGeneration);
                }
                self.upsert(pubkey, host, site, role, is_exit, 0)?;
                if let Some(n) = self.nodes.iter_mut().find(|n| n.pubkey == pubkey) {
                    n.upsert_gen = gen;
                }
                Ok(None)
            }
            MESH_MSG_REVOKE => {
                if payload.len() != 72 + MESH_MAC_LEN {
                    return Err(MeshError::InvalidInput);
                }
                let body = self.verify_mac(msg_type, payload)?;
                let pubkey = core::str::from_utf8(&body[..64]).map_err(|_| MeshError::InvalidInput)?;
                let gen = u64::from_be_bytes(body[64..72].try_into().unwrap());
                self.revoke(pubkey, gen)?;
                Ok(None)
            }
            MESH_MSG_SDP_SIGNAL => {
                if payload.len() < 67 {
                    return Err(MeshError::InvalidInput);
                }
                let pubkey = core::str::from_utf8(&payload[..64]).map_err(|_| MeshError::InvalidInput)?;
                if !valid_hex64(pubkey) {
                    return Err(MeshError::InvalidInput);
                }
                if self.is_revoked(pubkey) {
                    return Err(MeshError::UnknownPeer);
                }
                if self.auth_peer.as_deref().is_some_and(|p| p != pubkey) {
                    return Err(MeshError::AuthFailed);
                }
                if self.lookup_key(pubkey).is_none() {
                    return Err(MeshError::UnknownPeer);
                }
                let slen = u16::from_be_bytes([payload[64], payload[65]]) as usize;
                if slen == 0 || slen > MESH_MAX_SDP || 66 + slen != payload.len() {
                    return Err(MeshError::InvalidInput);
                }
                Ok(Some((pubkey.to_string(), payload[66..].to_vec())))
            }
            _ => Err(MeshError::InvalidInput),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vip_matches_c_implementation_byte_for_byte() {
        let pub_a = "a".repeat(64);
        // Verified live against C11 `vlink-ctrl` (`src/mesh/mesh_ctrl.c`): 100.124.134.79!
        assert_eq!(derive_vip(&pub_a).unwrap(), [100, 124, 134, 79]);
    }

    #[test]
    fn authenticated_upsert_revoke_and_sdp_parity() {
        let key = [0x7au8; 32];
        let mut r = MeshRoster::new(Some(key));
        let p1 = "1".repeat(64);
        let p2 = "2".repeat(64);
        r.upsert(&p1, "nas", "home-site", "admin", true, 1000).unwrap();
        assert_eq!(r.upsert(&p2, "localhost", "office", "member", false, 1000), Err(MeshError::InvalidInput));

        let node2 = MeshNode {
            pubkey: p2.clone(),
            hostname: "workstation".into(),
            site_id: "office".into(),
            role: "member".into(),
            vip: [0; 4],
            last_seen_ms: 0,
            upsert_gen: 1,
            is_exit_node: false,
        };
        let mut wire = MeshRoster::encode_upsert(&node2, &key).unwrap();
        wire[3] ^= 1;
        assert_eq!(r.dispatch(MESH_MSG_UPSERT, &wire), Err(MeshError::AuthFailed));
        wire[3] ^= 1;
        r.dispatch(MESH_MSG_UPSERT, &wire).unwrap();
        assert_eq!(r.dispatch(MESH_MSG_UPSERT, &wire), Err(MeshError::StaleGeneration));
        assert!(r.lookup_host("NAS.VLINK.").is_some());
        assert!(r.lookup_host("workstation.vlink").is_some());

        r.set_auth_peer(Some(&p1)).unwrap();
        let sdp = MeshRoster::encode_sdp(&p2, b"v=0\r\nsdp").unwrap();
        assert_eq!(r.dispatch(MESH_MSG_SDP_SIGNAL, &sdp), Err(MeshError::AuthFailed));
        r.set_auth_peer(Some(&p2)).unwrap();
        assert_eq!(r.dispatch(MESH_MSG_SDP_SIGNAL, &sdp).unwrap().unwrap().1, b"v=0\r\nsdp");
        r.set_auth_peer(None).unwrap();

        let rev = MeshRoster::encode_revoke(&p2, 5, &key).unwrap();
        r.dispatch(MESH_MSG_REVOKE, &rev).unwrap();
        assert!(r.is_revoked(&p2));
        assert_eq!(r.dispatch(MESH_MSG_SDP_SIGNAL, &sdp), Err(MeshError::UnknownPeer));
        assert_eq!(r.upsert(&p2, "workstation", "office", "member", false, 2000), Err(MeshError::Revoked));
    }
}
