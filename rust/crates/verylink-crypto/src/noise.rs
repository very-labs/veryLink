//! Pure-safe Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b handshake & encrypted transport cipher
//! (`#![forbid(unsafe_code)]`, zero external deps, automatic secret zeroization on drop).

use crate::aead;
use crate::blake2b::Blake2b;
use crate::ct::{zeroize_slice, Secret};
use crate::curve25519::{x25519, x25519_public_key};

const PROTOCOL_NAME: &[u8] = b"Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b";

fn blake2b_hash(data: &[u8]) -> [u8; 64] {
    let mut h = Blake2b::new(64);
    h.update(data);
    let mut out = [0u8; 64];
    h.finalize_into(&mut out);
    out
}

fn hmac_blake2b(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut k_block = [0u8; 128];
    if key.len() > 128 {
        k_block[..64].copy_from_slice(&blake2b_hash(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for i in 0..128 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Blake2b::new(64);
    inner.update(&ipad);
    inner.update(data);
    let mut ih = [0u8; 64];
    inner.finalize_into(&mut ih);

    let mut outer = Blake2b::new(64);
    outer.update(&opad);
    outer.update(&ih);
    let mut out = [0u8; 64];
    outer.finalize_into(&mut out);
    zeroize_slice(&mut k_block);
    zeroize_slice(&mut ipad);
    zeroize_slice(&mut opad);
    zeroize_slice(&mut ih);
    out
}

fn hkdf3(ck: &[u8; 64], ikm: &[u8]) -> ([u8; 64], [u8; 64], [u8; 64]) {
    let mut temp = hmac_blake2b(ck, ikm);
    let out1 = hmac_blake2b(&temp, &[1u8]);
    let mut in2 = [0u8; 65];
    in2[..64].copy_from_slice(&out1);
    in2[64] = 2u8;
    let out2 = hmac_blake2b(&temp, &in2);
    let mut in3 = [0u8; 65];
    in3[..64].copy_from_slice(&out2);
    in3[64] = 3u8;
    let out3 = hmac_blake2b(&temp, &in3);
    zeroize_slice(&mut temp);
    zeroize_slice(&mut in2);
    zeroize_slice(&mut in3);
    (out1, out2, out3)
}

fn noise_nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..12].copy_from_slice(&n.to_le_bytes());
    out
}

#[derive(Debug)]
pub struct TransportCipher {
    send_key: Secret<32>,
    recv_key: Secret<32>,
    send_nonce: u64,
    recv_max_nonce: u64,
    recv_window: u64, // 64-bit sliding anti-replay window
}

impl TransportCipher {
    pub fn encrypt(&mut self, aad: &[u8], pt: &[u8]) -> Option<(u64, Vec<u8>)> {
        if self.send_nonce == u64::MAX {
            return None;
        }
        let n = self.send_nonce;
        self.send_nonce += 1;
        let ct = aead::seal(self.send_key.as_bytes(), &noise_nonce(n), aad, pt);
        Some((n, ct))
    }

    pub fn decrypt(&mut self, nonce: u64, aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
        if nonce == u64::MAX {
            return None;
        }
        // Anti-replay check BEFORE decryption (only commit window update after tag verification!)
        if nonce <= self.recv_max_nonce {
            let diff = self.recv_max_nonce - nonce;
            if diff >= 64 || (self.recv_window & (1u64 << diff)) != 0 {
                return None;
            }
        }
        let pt = aead::open(self.recv_key.as_bytes(), &noise_nonce(nonce), aad, ct_and_tag)?;
        if nonce > self.recv_max_nonce {
            let shift = nonce - self.recv_max_nonce;
            self.recv_window = if shift >= 64 { 1 } else { (self.recv_window << shift) | 1 };
            self.recv_max_nonce = nonce;
        } else {
            let diff = self.recv_max_nonce - nonce;
            self.recv_window |= 1u64 << diff;
        }
        Some(pt)
    }
}

#[derive(Debug, Clone)]
struct SymmetricState {
    h: [u8; 64],
    ck: [u8; 64],
    k: Option<[u8; 32]>,
    n: u64,
}

impl Drop for SymmetricState {
    #[inline(never)]
    fn drop(&mut self) {
        zeroize_slice(&mut self.h);
        zeroize_slice(&mut self.ck);
        if let Some(ref mut k) = self.k {
            zeroize_slice(k);
        }
    }
}

impl SymmetricState {
    fn new(prologue: &[u8]) -> Self {
        // Noise Rev 34 §5.2: protocol_name.len() <= HASHLEN(64) => right-pad with zeros to 64 bytes
        let mut h = [0u8; 64];
        if PROTOCOL_NAME.len() <= 64 {
            h[..PROTOCOL_NAME.len()].copy_from_slice(PROTOCOL_NAME);
        } else {
            h = blake2b_hash(PROTOCOL_NAME);
        }
        let mut s = Self { h, ck: h, k: None, n: 0 };
        s.mix_hash(prologue);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut ctx = Blake2b::new(64);
        ctx.update(&self.h);
        ctx.update(data);
        ctx.finalize_into(&mut self.h);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, mut tk, _) = hkdf3(&self.ck, ikm);
        self.ck = ck;
        let mut k32 = [0u8; 32];
        k32.copy_from_slice(&tk[..32]);
        zeroize_slice(&mut tk);
        if let Some(ref mut old) = self.k {
            zeroize_slice(old);
        }
        self.k = Some(k32);
        self.n = 0;
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (ck, mut th, mut tk) = hkdf3(&self.ck, ikm);
        self.ck = ck;
        self.mix_hash(&th);
        let mut k32 = [0u8; 32];
        k32.copy_from_slice(&tk[..32]);
        zeroize_slice(&mut th);
        zeroize_slice(&mut tk);
        if let Some(ref mut old) = self.k {
            zeroize_slice(old);
        }
        self.k = Some(k32);
        self.n = 0;
    }

    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Vec<u8> {
        let ct = match &self.k {
            None => pt.to_vec(),
            Some(k) => {
                let c = aead::seal(k, &noise_nonce(self.n), &self.h, pt);
                self.n += 1;
                c
            }
        };
        self.mix_hash(&ct);
        ct
    }

    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Option<Vec<u8>> {
        let pt = match &self.k {
            None => ct.to_vec(),
            Some(k) => {
                let p = aead::open(k, &noise_nonce(self.n), &self.h, ct)?;
                self.n += 1;
                p
            }
        };
        self.mix_hash(ct);
        Some(pt)
    }

    fn split(&self, initiator: bool) -> TransportCipher {
        let (mut k1, mut k2, _) = hkdf3(&self.ck, &[]);
        let mut a = Secret::new([0u8; 32]);
        let mut b = Secret::new([0u8; 32]);
        a.as_mut_bytes().copy_from_slice(&k1[..32]);
        b.as_mut_bytes().copy_from_slice(&k2[..32]);
        zeroize_slice(&mut k1);
        zeroize_slice(&mut k2);
        let (send_key, recv_key) = if initiator { (a, b) } else { (b, a) };
        TransportCipher { send_key, recv_key, send_nonce: 0, recv_max_nonce: 0, recv_window: 0 }
    }
}

/// Complete 3-message Noise_XXpsk3 initiator/responder state machine.
#[derive(Debug)]
pub struct HandshakeState {
    sym: SymmetricState,
    initiator: bool,
    s_priv: Secret<32>,
    s_pub: [u8; 32],
    e_priv: Secret<32>,
    e_pub: [u8; 32],
    psk: Secret<32>,
    re: Option<[u8; 32]>,
    rs: Option<[u8; 32]>,
    step: u8,
}

impl HandshakeState {
    pub fn new(initiator: bool, prologue: &[u8], s_priv: [u8; 32], e_priv: [u8; 32], psk: [u8; 32]) -> Self {
        let s_pub = x25519_public_key(&s_priv);
        let e_pub = x25519_public_key(&e_priv);
        Self {
            sym: SymmetricState::new(prologue),
            initiator,
            s_priv: Secret::new(s_priv),
            s_pub,
            e_priv: Secret::new(e_priv),
            e_pub,
            psk: Secret::new(psk),
            re: None,
            rs: None,
            step: 0,
        }
    }

    pub fn remote_static_pub(&self) -> Option<[u8; 32]> { self.rs }

    /// Message 1 (-> e) per Noise Rev 34 §9.2 PSK mode: MixHash(e), MixKey(e), EncryptAndHash(payload).
    pub fn write_msg1(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if !self.initiator || self.step != 0 { return None; }
        let mut out = Vec::with_capacity(32 + payload.len() + 16);
        out.extend_from_slice(&self.e_pub);
        self.sym.mix_hash(&self.e_pub);
        self.sym.mix_key(&self.e_pub);
        out.extend_from_slice(&self.sym.encrypt_and_hash(payload));
        self.step = 1;
        Some(out)
    }

    pub fn read_msg1(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        if self.initiator || self.step != 0 || msg.len() < 32 + 16 { return None; }
        let re: [u8; 32] = msg[..32].try_into().ok()?;
        let mut sym = self.sym.clone();
        sym.mix_hash(&re);
        sym.mix_key(&re);
        let pt = sym.decrypt_and_hash(&msg[32..])?;
        self.sym = sym;
        self.re = Some(re);
        self.step = 1;
        Some(pt)
    }

    /// Message 2 (<- e, ee, s, es) per Noise Rev 34 §9.2 PSK mode: MixHash(e), MixKey(e), ...
    pub fn write_msg2(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if self.initiator || self.step != 1 { return None; }
        let re = self.re?;
        let mut sym = self.sym.clone();
        let mut out = Vec::with_capacity(96 + payload.len());
        out.extend_from_slice(&self.e_pub);
        sym.mix_hash(&self.e_pub);
        sym.mix_key(&self.e_pub);
        let ee = x25519(self.e_priv.as_bytes(), &re)?;
        sym.mix_key(ee.as_bytes());
        out.extend_from_slice(&sym.encrypt_and_hash(&self.s_pub));
        let es = x25519(self.s_priv.as_bytes(), &re)?;
        sym.mix_key(es.as_bytes());
        out.extend_from_slice(&sym.encrypt_and_hash(payload));
        self.sym = sym;
        self.step = 2;
        Some(out)
    }

    pub fn read_msg2(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        if !self.initiator || self.step != 1 || msg.len() < 32 + 48 + 16 { return None; }
        let re: [u8; 32] = msg[..32].try_into().ok()?;
        let mut sym = self.sym.clone();
        sym.mix_hash(&re);
        sym.mix_key(&re);
        let ee = x25519(self.e_priv.as_bytes(), &re)?;
        sym.mix_key(ee.as_bytes());
        let rs_vec = sym.decrypt_and_hash(&msg[32..80])?;
        let rs: [u8; 32] = rs_vec.try_into().ok()?;
        let es = x25519(self.e_priv.as_bytes(), &rs)?;
        sym.mix_key(es.as_bytes());
        let pt = sym.decrypt_and_hash(&msg[80..])?;
        // Commit atomically ONLY after all AEAD tags verify (zero corruption on spoofed UDP packets!)
        self.sym = sym;
        self.re = Some(re);
        self.rs = Some(rs);
        self.step = 2;
        Some(pt)
    }

    /// Message 3 (-> s, se, psk) + finalize into bidirectional `TransportCipher`.
    pub fn write_msg3_and_split(&mut self, payload: &[u8]) -> Option<(Vec<u8>, TransportCipher)> {
        if !self.initiator || self.step != 2 { return None; }
        let re = self.re?;
        let mut sym = self.sym.clone();
        let mut out = Vec::with_capacity(64 + payload.len());
        out.extend_from_slice(&sym.encrypt_and_hash(&self.s_pub));
        let se = x25519(self.s_priv.as_bytes(), &re)?;
        sym.mix_key(se.as_bytes());
        sym.mix_key_and_hash(self.psk.as_bytes());
        out.extend_from_slice(&sym.encrypt_and_hash(payload));
        let cipher = sym.split(true);
        self.sym = sym;
        self.step = 3;
        Some((out, cipher))
    }

    pub fn read_msg3_and_split(&mut self, msg: &[u8]) -> Option<(Vec<u8>, TransportCipher)> {
        if self.initiator || self.step != 2 || msg.len() < 48 + 16 { return None; }
        let mut sym = self.sym.clone();
        let rs_vec = sym.decrypt_and_hash(&msg[..48])?;
        let rs: [u8; 32] = rs_vec.try_into().ok()?;
        let se = x25519(self.e_priv.as_bytes(), &rs)?;
        sym.mix_key(se.as_bytes());
        sym.mix_key_and_hash(self.psk.as_bytes());
        let pt = sym.decrypt_and_hash(&msg[48..])?;
        let cipher = sym.split(false);
        self.sym = sym;
        self.rs = Some(rs);
        self.step = 3;
        Some((pt, cipher))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_xxpsk3_full_handshake_and_replay_window() {
        let psk = [0x99u8; 32];
        let mut ini = HandshakeState::new(true, b"vlink-v2", [0x11; 32], [0x22; 32], psk);
        let mut rsp = HandshakeState::new(false, b"vlink-v2", [0x33; 32], [0x44; 32], psk);

        let m1 = ini.write_msg1(b"hello").unwrap();
        assert_eq!(rsp.read_msg1(&m1).unwrap(), b"hello");

        let m2 = rsp.write_msg2(b"world").unwrap();
        assert_eq!(ini.read_msg2(&m2).unwrap(), b"world");
        assert_eq!(ini.remote_static_pub(), Some(x25519_public_key(&[0x33; 32])));

        let (m3, mut tx_i) = ini.write_msg3_and_split(b"auth").unwrap();
        let (pt3, mut tx_r) = rsp.read_msg3_and_split(&m3).unwrap();
        assert_eq!(pt3, b"auth");
        assert_eq!(rsp.remote_static_pub(), Some(x25519_public_key(&[0x11; 32])));

        let (n0, ct0) = tx_i.encrypt(b"lane-c", b"pkt0").unwrap();
        let (n1, ct1) = tx_i.encrypt(b"lane-c", b"pkt1").unwrap();
        assert_eq!((n0, n1), (0, 1));
        // Out-of-order arrival: pkt1 first, then pkt0 accepted once, then replayed pkt0 rejected!
        assert_eq!(tx_r.decrypt(n1, b"lane-c", &ct1).unwrap(), b"pkt1");
        assert_eq!(tx_r.decrypt(n0, b"lane-c", &ct0).unwrap(), b"pkt0");
        assert!(tx_r.decrypt(n0, b"lane-c", &ct0).is_none());
        assert!(tx_r.decrypt(n1, b"lane-c", &ct1).is_none());
    }
}
