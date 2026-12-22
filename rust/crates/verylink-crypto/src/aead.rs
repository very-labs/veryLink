//! Pure-safe RFC 8439 ChaCha20-Poly1305 AEAD (`#![forbid(unsafe_code)]`, zero external deps).
//! Verified against RFC 8439 Section 2.8.2 official test vector.

use crate::ct::{ct_eq, zeroize_slice};

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        init[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    init[12] = counter;
    init[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    init[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    init[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());

    let mut x = init;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    init.fill(0);
    x.fill(0);
    std::hint::black_box(&mut init);
    std::hint::black_box(&mut x);
    out
}

pub fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (d, &k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
        zeroize_slice(&mut ks);
    }
}

struct Poly1305 {
    r: [u64; 5],
    h: [u64; 5],
    pad: [u64; 4],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let k0 = u32::from_le_bytes(key[0..4].try_into().unwrap()) as u64;
        let k1 = u32::from_le_bytes(key[4..8].try_into().unwrap()) as u64;
        let k2 = u32::from_le_bytes(key[8..12].try_into().unwrap()) as u64;
        let k3 = u32::from_le_bytes(key[12..16].try_into().unwrap()) as u64;
        // Clamp r per RFC 8439 Section 2.5
        let c0 = k0 & 0x0fff_ffff;
        let c1 = k1 & 0x0fff_fffc;
        let c2 = k2 & 0x0fff_fffc;
        let c3 = k3 & 0x0fff_fffc;

        let r = [
            c0 & 0x03ff_ffff,
            ((c0 >> 26) | (c1 << 6)) & 0x03ff_ffff,
            ((c1 >> 20) | (c2 << 12)) & 0x03ff_ffff,
            ((c2 >> 14) | (c3 << 18)) & 0x03ff_ffff,
            c3 >> 8,
        ];
        let pad = [
            u32::from_le_bytes(key[16..20].try_into().unwrap()) as u64,
            u32::from_le_bytes(key[20..24].try_into().unwrap()) as u64,
            u32::from_le_bytes(key[24..28].try_into().unwrap()) as u64,
            u32::from_le_bytes(key[28..32].try_into().unwrap()) as u64,
        ];
        Self { r, h: [0; 5], pad }
    }

    fn block(&mut self, msg: &[u8], is_final: bool) {
        let mut b = [0u8; 17];
        b[..msg.len()].copy_from_slice(msg);
        if !is_final || !msg.is_empty() {
            b[msg.len()] = 1;
        }
        let m0 = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
        let m1 = u32::from_le_bytes(b[4..8].try_into().unwrap()) as u64;
        let m2 = u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64;
        let m3 = u32::from_le_bytes(b[12..16].try_into().unwrap()) as u64;
        let hibit = (b[16] as u64) << 24;

        self.h[0] += m0 & 0x03ff_ffff;
        self.h[1] += ((m0 >> 26) | (m1 << 6)) & 0x03ff_ffff;
        self.h[2] += ((m1 >> 20) | (m2 << 12)) & 0x03ff_ffff;
        self.h[3] += ((m2 >> 14) | (m3 << 18)) & 0x03ff_ffff;
        self.h[4] += (m3 >> 8) | hibit;

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = [r1 * 5, r2 * 5, r3 * 5, r4 * 5];
        let [h0, h1, h2, h3, h4] = self.h;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26; self.h[0] = d0 & 0x03ff_ffff;
        d1 += c; c = d1 >> 26; self.h[1] = d1 & 0x03ff_ffff;
        d2 += c; c = d2 >> 26; self.h[2] = d2 & 0x03ff_ffff;
        d3 += c; c = d3 >> 26; self.h[3] = d3 & 0x03ff_ffff;
        d4 += c; c = d4 >> 26; self.h[4] = d4 & 0x03ff_ffff;
        self.h[0] += c * 5; c = self.h[0] >> 26; self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            if chunk.len() == 16 {
                self.block(chunk, false);
            } else {
                let mut z = [0u8; 16];
                z[..chunk.len()].copy_from_slice(chunk);
                self.block(&z, false);
            }
        }
    }

    fn finish(mut self) -> [u8; 16] {
        let mut c = self.h[1] >> 26; self.h[1] &= 0x03ff_ffff;
        self.h[2] += c; c = self.h[2] >> 26; self.h[2] &= 0x03ff_ffff;
        self.h[3] += c; c = self.h[3] >> 26; self.h[3] &= 0x03ff_ffff;
        self.h[4] += c; c = self.h[4] >> 26; self.h[4] &= 0x03ff_ffff;
        self.h[0] += c * 5; c = self.h[0] >> 26; self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;

        // Compute h - p = h + 5 - 2^130
        let mut g0 = self.h[0] + 5; c = g0 >> 26; g0 &= 0x03ff_ffff;
        let mut g1 = self.h[1] + c; c = g1 >> 26; g1 &= 0x03ff_ffff;
        let mut g2 = self.h[2] + c; c = g2 >> 26; g2 &= 0x03ff_ffff;
        let mut g3 = self.h[3] + c; c = g3 >> 26; g3 &= 0x03ff_ffff;
        let g4 = self.h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        let nmask = !mask;
        let h0 = (self.h[0] & nmask) | (g0 & mask);
        let h1 = (self.h[1] & nmask) | (g1 & mask);
        let h2 = (self.h[2] & nmask) | (g2 & mask);
        let h3 = (self.h[3] & nmask) | (g3 & mask);
        let h4 = (self.h[4] & nmask) | (g4 & mask);

        let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let t0 = f0 + self.pad[0];
        let t1 = f1 + self.pad[1] + (t0 >> 32);
        let t2 = f2 + self.pad[2] + (t1 >> 32);
        let t3 = f3 + self.pad[3] + (t2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(t0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(t1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(t2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(t3 as u32).to_le_bytes());
        self.r.fill(0);
        self.h.fill(0);
        self.pad.fill(0);
        std::hint::black_box(&mut self.r);
        std::hint::black_box(&mut self.pad);
        tag
    }
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);
    zeroize_slice(&mut blk0);

    let mut poly = Poly1305::new(&otk);
    zeroize_slice(&mut otk);
    poly.update_padded(aad);
    poly.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    poly.block(&lens, false);
    poly.finish()
}

/// RFC 8439 ChaCha20-Poly1305 encrypt: returns `ciphertext || 16-byte tag`.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    chacha20_xor(key, 1, nonce, &mut out);
    let tag = poly1305_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// RFC 8439 ChaCha20-Poly1305 decrypt & constant-time verify.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let ct_len = ciphertext_and_tag.len() - 16;
    let (ct, tag) = ciphertext_and_tag.split_at(ct_len);
    let mut expected = poly1305_aead_tag(key, nonce, aad, ct);
    let ok = ct_eq(&expected, tag);
    zeroize_slice(&mut expected);
    if !ok {
        return None;
    }
    let mut pt = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Some(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_section_2_8_2_aead_vector() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
            0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
            0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad: [u8; 12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ct = seal(&key, &nonce, &aad, pt);
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
            0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
        ];
        assert_eq!(&ct[ct.len() - 16..], &expected_tag);
        assert_eq!(open(&key, &nonce, &aad, &ct).unwrap(), pt);
        ct[0] ^= 1;
        assert!(open(&key, &nonce, &aad, &ct).is_none());
    }
}
